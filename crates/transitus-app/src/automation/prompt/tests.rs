use std::collections::{BTreeMap, HashSet};

use iced::keyboard::key::Named;
use serde_json::{Value, json};
use tokio::sync::oneshot;
use transitus_script::api::{
    CheckOption, ChecklistRequest, ChoiceOption, ChooseButton, ChooseRequest, ConfirmRequest,
    FormChoice, FormField, FormFieldType, FormRequest, FormValue, InputRequest, SecretRequest,
    SelectRequest,
};

use super::draft::{Draft, Entry, Standing};
use super::view::{Block, banner_text};
use super::*;
use crate::dialogs::keys::harness::Ui;

type Pending = oneshot::Receiver<Result<UiAnswer, ApiError>>;

struct Fixture {
    prompts: ScriptPrompts,
    clock: Arc<ManualClock>,
    next: PromptId,
}

impl Fixture {
    fn new() -> Self {
        let clock = ManualClock::new();
        Self {
            prompts: ScriptPrompts::with_clock(clock.clone()),
            clock,
            next: 1,
        }
    }

    /// A fixture whose only dialog has been on screen long enough to be answered.
    fn armed(prompt: UiPrompt) -> (Self, Pending) {
        let mut fx = Self::new();
        let pending = fx.ask(&CallOrigin::anonymous(), prompt);
        fx.pass(ARMING_DELAY);
        (fx, pending)
    }

    fn ask(&mut self, origin: &CallOrigin, prompt: UiPrompt) -> Pending {
        let (tx, rx) = oneshot::channel();
        let id = self.next;
        self.next += 1;
        self.prompts.push(
            id,
            origin.clone(),
            DialogOwner::Recent,
            prompt,
            crate::vnc::Reply::new(tx),
        );
        rx
    }

    fn pass(&self, time: Duration) {
        self.clock.advance(time);
    }

    fn send(&mut self, message: Message) -> Outcome {
        self.prompts.update(message)
    }

    fn ui(&self) -> Ui<'_, Message> {
        Ui::new(self.prompts.view().expect("a dialog"))
    }
}

fn answer(pending: &mut Pending) -> Option<Result<UiAnswer, ApiError>> {
    pending.try_recv().ok()
}

fn run(number: u8) -> CallOrigin {
    CallOrigin::new(format!("script{number}.lua"), true).with_run(RunKey::generate())
}

fn option(value: &str) -> ChoiceOption {
    ChoiceOption {
        value: value.into(),
        label: None,
        description: None,
        disabled: None,
    }
}

fn disabled(value: &str) -> ChoiceOption {
    ChoiceOption {
        disabled: Some(true),
        ..option(value)
    }
}

fn check(value: &str, checked: bool, disabled: bool) -> CheckOption {
    CheckOption {
        value: value.into(),
        label: None,
        description: None,
        disabled: disabled.then_some(true),
        checked: checked.then_some(true),
    }
}

fn confirm(danger: bool) -> UiPrompt {
    UiPrompt::Confirm(ConfirmRequest {
        danger,
        ..ConfirmRequest::default()
    })
}

fn select(options: Vec<ChoiceOption>, default: Option<&str>, filter: bool) -> UiPrompt {
    UiPrompt::Select(SelectRequest {
        options,
        default: default.map(str::to_owned),
        filter,
        ..SelectRequest::default()
    })
}

fn choose(values: &[&str], default: Option<&str>) -> UiPrompt {
    UiPrompt::Choose(ChooseRequest {
        buttons: values
            .iter()
            .map(|value| ChooseButton {
                value: (*value).into(),
                label: None,
                danger: None,
            })
            .collect(),
        default: default.map(str::to_owned),
        ..ChooseRequest::default()
    })
}

fn checklist(options: Vec<CheckOption>, min: Option<u32>, max: Option<u32>) -> UiPrompt {
    UiPrompt::Checklist(ChecklistRequest {
        options,
        min,
        max,
        ..ChecklistRequest::default()
    })
}

fn input(default: Option<&str>, pattern: Option<&str>) -> UiPrompt {
    UiPrompt::Input(InputRequest {
        default: default.map(str::to_owned),
        pattern: pattern.map(str::to_owned),
        ..InputRequest::default()
    })
}

fn field(name: &str, field_type: FormFieldType) -> FormField {
    FormField {
        name: name.into(),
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

fn choices(values: &[&str]) -> Option<Vec<FormChoice>> {
    Some(
        values
            .iter()
            .map(|value| FormChoice {
                value: (*value).into(),
                label: None,
            })
            .collect(),
    )
}

/// One field of every type.
fn full_form() -> UiPrompt {
    UiPrompt::Form(FormRequest {
        fields: vec![
            FormField {
                pattern: Some("^[a-z]+$".into()),
                required: Some(true),
                ..field("name", FormFieldType::String)
            },
            FormField {
                min: Some(1.0),
                max: Some(65535.0),
                ..field("port", FormFieldType::Integer)
            },
            field("ratio", FormFieldType::Number),
            field("enabled", FormFieldType::Boolean),
            FormField {
                choices: choices(&["a", "b"]),
                ..field("mode", FormFieldType::Choice)
            },
            FormField {
                choices: choices(&["x", "y", "z"]),
                ..field("tags", FormFieldType::Multichoice)
            },
        ],
        ..FormRequest::default()
    })
}

fn all_kinds() -> Vec<UiPrompt> {
    vec![
        confirm(false),
        select(vec![option("a"), option("b")], None, false),
        choose(&["go", "stop"], None),
        checklist(vec![check("a", false, false)], None, None),
        input(None, None),
        full_form(),
        secret(true),
    ]
}

fn secret(confirm: bool) -> UiPrompt {
    UiPrompt::Secret(SecretRequest {
        confirm,
        ..SecretRequest::default()
    })
}

/// What the script receives for `answer`.
fn result(prompt: &UiPrompt, answer: UiAnswer) -> Value {
    prompt.answer(answer).expect("fits the request")
}

fn taken(pending: &mut Pending) -> UiAnswer {
    answer(pending).expect("answered").expect("an answer")
}

#[test]
fn dialogs_come_up_in_the_order_the_calls_arrived() {
    let mut fx = Fixture::new();
    let mut first = fx.ask(&run(1), confirm(false));
    let _second = fx.ask(&run(1), confirm(false));
    let mut third = fx.ask(&run(1), confirm(false));
    assert_eq!(fx.prompts.front_id(), Some(1));
    assert_eq!(fx.prompts.len(), 3);

    // The one behind goes away without a word; the others keep their places.
    assert_eq!(fx.prompts.withdraw(2), Outcome::Nothing);
    assert_eq!(fx.send(Message::Cancel), Outcome::Focus);

    assert_eq!(taken(&mut first), UiAnswer::Dismissed);
    assert_eq!(fx.prompts.front_id(), Some(3));
    assert!(answer(&mut third).is_none());
    fx.send(Message::Cancel);
    assert_eq!(taken(&mut third), UiAnswer::Dismissed);
    assert!(!fx.prompts.has_prompt());
}

#[test]
fn a_run_may_have_four_dialogs_and_sixteen_fit_in_all() {
    let mut fx = Fixture::new();
    let first = run(1);
    let mut asked: Vec<Pending> = (0..MAX_PER_ORIGIN)
        .map(|_| fx.ask(&first, confirm(false)))
        .collect();
    assert!(asked.iter_mut().all(|pending| answer(pending).is_none()));

    let mut fifth = fx.ask(&first, confirm(false));
    let err = answer(&mut fifth)
        .expect("refused at once")
        .expect_err("limit");
    assert_eq!(err.kind, ErrorKind::Unavailable);
    assert_eq!(err.message, "too many open script prompts");
    assert_eq!(fx.prompts.len(), MAX_PER_ORIGIN);

    // Answering one makes room for the same run again.
    fx.pass(ARMING_DELAY);
    fx.send(Message::Yes);
    let mut again = fx.ask(&first, confirm(false));
    assert!(answer(&mut again).is_none());
    assert_eq!(fx.prompts.len(), MAX_PER_ORIGIN);

    for number in 2..=4 {
        let origin = run(number);
        for _ in 0..MAX_PER_ORIGIN {
            let mut pending = fx.ask(&origin, confirm(false));
            assert!(answer(&mut pending).is_none());
            asked.push(pending);
        }
    }
    assert_eq!(fx.prompts.len(), MAX_TOTAL);
    let mut seventeenth = fx.ask(&run(5), confirm(false));
    let err = answer(&mut seventeenth)
        .expect("refused")
        .expect_err("limit");
    assert_eq!(err.kind, ErrorKind::Unavailable);
    assert_eq!(fx.prompts.len(), MAX_TOTAL);
}

#[test]
fn callers_without_a_run_are_counted_by_their_name() {
    let mut fx = Fixture::new();
    let nameless = CallOrigin::anonymous();
    let _asked: Vec<Pending> = (0..MAX_PER_ORIGIN)
        .map(|_| fx.ask(&nameless, confirm(false)))
        .collect();

    let mut refused = fx.ask(&nameless, confirm(false));
    let mut other = fx.ask(&CallOrigin::new("other.py", true), confirm(false));

    assert!(answer(&mut refused).expect("refused").is_err());
    assert!(
        answer(&mut other).is_none(),
        "another name has its own room"
    );
}

#[test]
fn a_call_that_stopped_waiting_loses_its_dialog() {
    let mut fx = Fixture::new();
    let gone = fx.ask(&run(1), confirm(false));
    let _kept = fx.ask(&run(2), confirm(false));
    assert_eq!(fx.prompts.len(), 2);

    // The script was cancelled or timed out: nobody holds the receiver any more.
    drop(gone);

    assert_eq!(fx.prompts.len(), 1);
    assert_eq!(fx.prompts.front_id(), Some(2));
    assert_eq!(fx.prompts.withdraw(2), Outcome::Nothing);
    assert!(!fx.prompts.has_prompt());
    assert!(fx.prompts.view().is_none());
}

#[test]
fn closing_the_queue_dismisses_what_waits() {
    let mut fx = Fixture::new();
    let mut waiting = fx.ask(&run(1), select(vec![option("a")], None, false));

    drop(fx);

    assert_eq!(taken(&mut waiting), UiAnswer::Dismissed);
}

#[test]
fn choosing_is_ignored_for_the_first_400_ms_and_cancelling_never_is() {
    let mut fx = Fixture::new();
    let mut pending = fx.ask(&run(1), confirm(false));

    fx.pass(Duration::from_millis(100));
    fx.send(Message::Yes);
    assert!(
        answer(&mut pending).is_none(),
        "Enter at 100 ms does nothing"
    );

    fx.pass(Duration::from_millis(400));
    fx.send(Message::Yes);
    assert_eq!(taken(&mut pending), UiAnswer::Confirm(true));

    let mut cancelled = fx.ask(&run(1), confirm(false));
    fx.send(Message::Cancel);
    assert_eq!(taken(&mut cancelled), UiAnswer::Dismissed, "Escape at once");
}

#[test]
fn typing_is_not_held_back_but_picking_and_submitting_are() {
    let mut fx = Fixture::new();
    let mut pending = fx.ask(&run(1), input(None, None));

    fx.send(Message::Edit(0, Edit::Text("core".into())));
    fx.send(Message::Submit);
    assert!(answer(&mut pending).is_none(), "OK is held back");

    fx.pass(ARMING_DELAY);
    fx.send(Message::Submit);
    assert_eq!(taken(&mut pending), UiAnswer::Input("core".into()));
}

#[test]
fn the_next_dialog_has_a_window_of_its_own() {
    let mut fx = Fixture::new();
    let mut first = fx.ask(&run(1), confirm(false));
    let mut second = fx.ask(&run(1), confirm(false));
    fx.pass(ARMING_DELAY);

    fx.send(Message::Yes);
    fx.send(Message::Yes);
    assert_eq!(taken(&mut first), UiAnswer::Confirm(true));
    assert!(
        answer(&mut second).is_none(),
        "the second dialog only just appeared"
    );

    fx.pass(ARMING_DELAY);
    fx.send(Message::Yes);
    assert_eq!(taken(&mut second), UiAnswer::Confirm(true));
}

#[test]
fn escape_cancels_every_kind_of_dialog() {
    for prompt in all_kinds() {
        let method = prompt.method();
        let (fx, _pending) = Fixture::armed(prompt);

        let messages = fx.ui().tap(Named::Escape);

        assert!(matches!(messages.as_slice(), [Message::Cancel]), "{method}");
    }
}

#[test]
fn enter_with_nothing_focused_presses_nothing_in_any_dialog() {
    for prompt in all_kinds() {
        let method = prompt.method();
        let (fx, _pending) = Fixture::armed(prompt);

        assert!(fx.ui().tap(Named::Enter).is_empty(), "{method}");
    }
}

#[test]
fn enter_in_a_text_field_does_not_accept() {
    let (fx, _pending) = Fixture::armed(input(Some("core"), None));
    let mut ui = fx.ui();
    ui.focus(FOCUS_ID);

    assert!(ui.tap(Named::Enter).is_empty());
}

#[test]
fn a_dialog_with_a_title_shows_it_as_a_window_title() {
    use crate::widgets::annotated::probe::collect;
    use crate::widgets::ui::Part;

    let (fx, _pending) = Fixture::armed(UiPrompt::Confirm(ConfirmRequest {
        title: Some("Remove the backup".into()),
        ..ConfirmRequest::default()
    }));

    assert_eq!(
        collect::<Part, _>(fx.prompts.view().expect("a dialog")),
        [Part::WindowTitle("Remove the backup".to_owned())]
    );
}

#[test]
fn a_destructive_confirm_starts_on_no_and_enter_there_says_no() {
    let (fx, _pending) = Fixture::armed(confirm(true));
    let mut ui = fx.ui();
    ui.focus(FOCUS_ID);

    assert_eq!(ui.focused_position(), Some(0), "No comes first");
    let messages = ui.tap(Named::Enter);
    assert!(
        matches!(messages.as_slice(), [Message::Cancel]),
        "{messages:?}"
    );
}

#[test]
fn focus_starts_on_the_first_input_or_the_safest_button() {
    let many: Vec<ChoiceOption> = (0..13).map(|i| option(&format!("o{i}"))).collect();
    let cases = [
        (confirm(false), 1, "Yes of a plain confirm"),
        (confirm(true), 0, "No of a destructive one"),
        (choose(&["go", "stop"], None), 2, "Cancel of a choose"),
        (
            choose(&["go", "stop"], Some("stop")),
            1,
            "the default button",
        ),
        (select(vec![option("a")], None, true), 0, "the filter box"),
        (
            select(many, None, false),
            0,
            "the filter box of a long list",
        ),
        (
            select(vec![disabled("a"), option("b")], None, false),
            0,
            "the first row that can be picked",
        ),
        (
            checklist(
                vec![check("a", false, true), check("b", false, false)],
                None,
                None,
            ),
            2,
            "the first option that can be checked, after the two helpers",
        ),
        (input(None, None), 0, "the field"),
        (full_form(), 0, "the first field"),
        (secret(true), 0, "the secret"),
    ];
    for (prompt, position, what) in cases {
        let (fx, _pending) = Fixture::armed(prompt);
        let mut ui = fx.ui();
        ui.focus(FOCUS_ID);

        assert_eq!(ui.focused_position(), Some(position), "{what}");
    }
}

#[test]
fn tab_reaches_every_control_of_every_dialog() {
    let many: Vec<ChoiceOption> = (0..13).map(|i| option(&format!("o{i}"))).collect();
    let cases = [
        (confirm(false), 2),
        (choose(&["go", "stop", "wait"], None), 4),
        (
            select(
                vec![option("a"), disabled("b"), option("c")],
                Some("a"),
                false,
            ),
            4,
        ),
        (select(many, Some("o1"), false), 16),
        (
            checklist(
                vec![
                    check("a", true, false),
                    check("b", false, true),
                    check("c", false, false),
                ],
                Some(1),
                None,
            ),
            6,
        ),
        (input(Some("core"), None), 3),
        (full_form(), 10),
    ];
    for (prompt, stops) in cases {
        let method = prompt.method();
        let (fx, _pending) = Fixture::armed(prompt);
        let mut ui = fx.ui();
        let mut visited = HashSet::new();
        for _ in 0..stops {
            ui.tab();
            visited.insert(ui.focused_position().expect("focus moved"));
        }

        assert_eq!(
            visited.len(),
            stops,
            "{method}: {stops} controls in Tab order"
        );
        assert_eq!(ui.focusables().len(), stops, "{method}");
    }
}

#[test]
fn a_confirm_answers_yes_no_and_dismissed() {
    let prompt = confirm(false);
    let (mut fx, mut pending) = Fixture::armed(prompt.clone());
    fx.send(Message::Yes);
    let yes = taken(&mut pending);
    assert_eq!(result(&prompt, yes), json!({ "confirmed": true }));

    let mut no = fx.ask(&run(1), prompt.clone());
    fx.send(Message::Cancel);
    let dismissed = taken(&mut no);
    assert_eq!(result(&prompt, dismissed), json!({ "confirmed": false }));
}

#[test]
fn a_selection_answers_the_picked_value_and_skips_disabled_options() {
    let prompt = select(vec![option("a"), disabled("b"), option("c")], None, false);
    let (mut fx, mut pending) = Fixture::armed(prompt.clone());

    fx.send(Message::Submit);
    assert!(answer(&mut pending).is_none(), "nothing is picked");
    fx.send(Message::Pick("b".into()));
    fx.send(Message::Submit);
    assert!(
        answer(&mut pending).is_none(),
        "a disabled option cannot be picked"
    );
    fx.send(Message::Step(true));
    fx.send(Message::Step(true));
    fx.send(Message::Step(true));
    fx.send(Message::Step(false));
    fx.send(Message::Submit);

    let picked = taken(&mut pending);
    assert_eq!(
        result(&prompt, picked),
        json!({ "submitted": true, "value": "a" }),
        "the arrows go a, c (b is skipped), stay at c, back to a"
    );
}

#[test]
fn the_filter_narrows_the_list_and_drops_a_pick_it_hides() {
    let options = vec![option("alpha"), option("bravo"), option("charlie")];
    let prompt = select(options.clone(), Some("alpha"), true);
    let (mut fx, mut pending) = Fixture::armed(prompt.clone());

    fx.send(Message::Filter("RAV".into()));
    fx.send(Message::Submit);
    assert!(
        answer(&mut pending).is_none(),
        "the pick is hidden by the filter"
    );
    fx.send(Message::Step(true));
    fx.send(Message::Submit);

    let picked = taken(&mut pending);
    assert_eq!(
        result(&prompt, picked),
        json!({ "submitted": true, "value": "bravo" })
    );
    assert_eq!(Draft::shown(&options, "ch").len(), 1);
    assert!(Draft::shown(&options, "none of them").is_empty());
}

#[test]
fn a_choose_answers_the_pressed_button_only() {
    let prompt = choose(&["go", "stop"], None);
    let (mut fx, mut pending) = Fixture::armed(prompt.clone());

    fx.send(Message::Choose("rm -rf".into()));
    assert!(
        answer(&mut pending).is_none(),
        "not a button of this dialog"
    );
    fx.send(Message::Choose("stop".into()));

    let pressed = taken(&mut pending);
    assert_eq!(
        result(&prompt, pressed),
        json!({ "submitted": true, "value": "stop" })
    );
}

#[test]
fn a_checklist_waits_for_its_bounds_and_answers_in_option_order() {
    let prompt = checklist(
        vec![
            check("a", false, false),
            check("b", true, true),
            check("c", false, false),
            check("d", false, false),
        ],
        Some(2),
        Some(3),
    );
    let (mut fx, mut pending) = Fixture::armed(prompt.clone());

    fx.send(Message::Submit);
    assert!(answer(&mut pending).is_none(), "one checked, two needed");
    fx.send(Message::Toggle(1, false));
    fx.send(Message::CheckAll(true));
    fx.send(Message::Submit);
    assert!(
        answer(&mut pending).is_none(),
        "four checked, three allowed"
    );
    fx.send(Message::CheckAll(false));
    fx.send(Message::Toggle(3, true));
    fx.send(Message::Toggle(0, true));
    fx.send(Message::Submit);

    let checked = taken(&mut pending);
    assert_eq!(
        result(&prompt, checked),
        json!({ "submitted": true, "values": ["a", "b", "d"] }),
        "the disabled option kept its start state through select none"
    );
}

#[test]
fn an_input_follows_the_pattern_and_the_length() {
    let prompt = UiPrompt::Input(InputRequest {
        pattern: Some("^[a-z]+$".into()),
        max_length: Some(5),
        ..InputRequest::default()
    });
    let (mut fx, mut pending) = Fixture::armed(prompt.clone());

    for bad in ["Core", "toolong"] {
        fx.send(Message::Edit(0, Edit::Text(bad.into())));
        fx.send(Message::Submit);
        assert!(answer(&mut pending).is_none(), "{bad} breaks a rule");
    }
    fx.send(Message::Edit(0, Edit::Text("core".into())));
    fx.send(Message::Submit);

    let typed = taken(&mut pending);
    assert_eq!(
        result(&prompt, typed),
        json!({ "submitted": true, "value": "core" })
    );
}

#[test]
fn a_form_answers_each_field_in_its_own_type() {
    let prompt = full_form();
    let (mut fx, mut pending) = Fixture::armed(prompt.clone());

    fx.send(Message::Submit);
    assert!(answer(&mut pending).is_none(), "the required name is empty");
    fx.send(Message::Edit(0, Edit::Text("Bad1".into())));
    fx.send(Message::Submit);
    assert!(
        answer(&mut pending).is_none(),
        "the name breaks its pattern"
    );
    fx.send(Message::Edit(0, Edit::Text("core".into())));
    fx.send(Message::Edit(1, Edit::Text("99999".into())));
    fx.send(Message::Submit);
    assert!(answer(&mut pending).is_none(), "the port is out of range");
    fx.send(Message::Edit(1, Edit::Text("22".into())));
    fx.send(Message::Edit(2, Edit::Text("0.5".into())));
    fx.send(Message::Edit(3, Edit::Check(true)));
    fx.send(Message::Edit(4, Edit::Pick("b".into())));
    fx.send(Message::Edit(5, Edit::Toggle(0, true)));
    fx.send(Message::Edit(5, Edit::Toggle(2, true)));
    fx.send(Message::Submit);

    let submitted = taken(&mut pending);
    assert_eq!(
        result(&prompt, submitted),
        json!({
            "submitted": true,
            "values": {
                "enabled": true,
                "mode": "b",
                "name": "core",
                "port": 22,
                "ratio": 0.5,
                "tags": ["x", "z"],
            }
        })
    );
}

#[test]
fn a_form_says_what_is_wrong_with_a_field() {
    let UiPrompt::Form(request) = full_form() else {
        unreachable!()
    };
    let port = &request.fields[1];
    let mut entry = Entry::of(port);

    entry.apply(Edit::Text("ssh".into()));
    assert_eq!(
        entry.standing(port),
        Standing::Invalid("Enter a whole number".into())
    );
    entry.apply(Edit::Text("0".into()));
    assert!(matches!(entry.standing(port), Standing::Invalid(_)));
    entry.apply(Edit::Text(String::new()));
    assert_eq!(
        entry.standing(port),
        Standing::Ready(None),
        "optional and empty"
    );
    let name = &request.fields[0];
    assert_eq!(Entry::of(name).standing(name), Standing::Missing);
}

#[test]
fn defaults_are_what_the_dialog_starts_with() {
    let prompt = UiPrompt::Form(FormRequest {
        fields: vec![
            FormField {
                default: Some(FormValue::Text("core".into())),
                ..field("name", FormFieldType::String)
            },
            FormField {
                default: Some(FormValue::Bool(true)),
                ..field("enabled", FormFieldType::Boolean)
            },
            FormField {
                default: Some(FormValue::List(vec!["y".into()])),
                choices: choices(&["x", "y"]),
                ..field("tags", FormFieldType::Multichoice)
            },
        ],
        ..FormRequest::default()
    });
    let (mut fx, mut pending) = Fixture::armed(prompt.clone());

    fx.send(Message::Submit);

    let submitted = taken(&mut pending);
    assert_eq!(
        result(&prompt, submitted),
        json!({
            "submitted": true,
            "values": { "enabled": true, "name": "core", "tags": ["y"] }
        })
    );
}

#[test]
fn the_banner_names_the_script_from_the_origin_and_nothing_else() {
    assert_eq!(
        banner_text(&CallOrigin::new("backup.lua", true)),
        "Script backup.lua asks"
    );
    assert_eq!(banner_text(&CallOrigin::anonymous()), "A script asks");
    assert_eq!(
        banner_text(&CallOrigin::new("  \u{7}\u{202e}  ", true)),
        "A script asks",
        "a label of nothing but control characters is no name"
    );
    assert_eq!(
        banner_text(&CallOrigin::new("a\u{202e}b\nc.lua", true)),
        "Script abc.lua asks",
        "control and direction characters are removed"
    );
    let long = banner_text(&CallOrigin::new("x".repeat(500), true));
    assert!(long.chars().count() < 100, "{long}");
    assert!(long.ends_with("... asks"), "{long}");
}

#[test]
fn a_title_that_imitates_a_system_dialog_does_not_change_the_banner() {
    let origin = CallOrigin::new("sneaky.lua", true);
    let prompt = UiPrompt::Confirm(ConfirmRequest {
        title: Some("Unknown host key - Accept?".into()),
        message: Some("Vault unlock\u{7}".into()),
        ..ConfirmRequest::default()
    });
    let mut fx = Fixture::new();
    let _pending = fx.ask(&origin, prompt);

    assert_eq!(banner_text(&origin), "Script sneaky.lua asks");
    // The dialog draws without the text it cannot show.
    drop(fx.ui());
}

const TYPED: &str = "hunter2";

#[test]
fn a_secret_is_typed_into_a_masked_field_and_no_message_prints_it() {
    let (fx, _pending) = Fixture::armed(secret(false));
    let mut ui = fx.ui();
    ui.focus(FOCUS_ID);

    let messages = ui.type_text(TYPED);

    assert!(
        matches!(
            messages.last(),
            Some(Message::Edit(0, Edit::Secret(text))) if text == TYPED
        ),
        "{messages:?}"
    );
    let printed = format!("{messages:?}");
    assert!(!printed.contains(TYPED), "{printed}");
}

#[test]
fn a_confirmed_secret_is_answered_once_both_typings_match() {
    let prompt = secret(true);
    let (mut fx, mut pending) = Fixture::armed(prompt.clone());

    fx.send(Message::Submit);
    assert!(answer(&mut pending).is_none(), "nothing typed");
    fx.send(Message::Edit(0, Edit::Secret(TYPED.into())));
    fx.send(Message::Submit);
    assert!(answer(&mut pending).is_none(), "not typed again");
    fx.send(Message::Edit(1, Edit::Secret("hunter3".into())));
    fx.send(Message::Submit);
    assert!(answer(&mut pending).is_none(), "the typings differ");
    fx.send(Message::Edit(1, Edit::Secret(TYPED.into())));
    fx.send(Message::Submit);

    let UiAnswer::Secret(typed) = taken(&mut pending) else {
        panic!("a secret answer");
    };
    assert_eq!(typed.expose_secret(), TYPED);
    assert!(!format!("{typed:?}").contains(TYPED));
}

#[test]
fn a_secret_says_what_is_wrong_without_repeating_it() {
    let prompt = UiPrompt::Secret(SecretRequest {
        confirm: true,
        max_length: Some(4),
        ..SecretRequest::default()
    });
    let mut draft = Draft::of(&prompt);

    assert_eq!(draft.secret_standing(&prompt), Some(Standing::Missing));
    draft.edit(0, Edit::Secret(TYPED.into()));
    let Some(Standing::Invalid(too_long)) = draft.secret_standing(&prompt) else {
        panic!("too long");
    };
    draft.edit(0, Edit::Secret("abc".into()));
    draft.edit(1, Edit::Secret("abd".into()));

    assert!(!too_long.contains(TYPED), "{too_long}");
    assert_eq!(
        draft.secret_standing(&prompt),
        Some(Standing::Invalid(
            strings::SCRIPT_PROMPT_SECRET_MISMATCH.to_owned()
        ))
    );
    assert!(draft.answer(&prompt).is_none());
}

#[test]
fn a_form_secret_is_answered_apart_from_the_values() {
    let prompt = UiPrompt::Form(FormRequest {
        fields: vec![
            field("user", FormFieldType::String),
            FormField {
                required: Some(true),
                max_length: Some(8),
                ..field("pw", FormFieldType::Secret)
            },
            field("token", FormFieldType::Secret),
        ],
        ..FormRequest::default()
    });
    let (mut fx, mut pending) = Fixture::armed(prompt.clone());

    fx.send(Message::Edit(0, Edit::Text("root".into())));
    fx.send(Message::Submit);
    assert!(answer(&mut pending).is_none(), "the password is required");
    fx.send(Message::Edit(1, Edit::Secret("much-too-long".into())));
    fx.send(Message::Submit);
    assert!(answer(&mut pending).is_none(), "longer than 8");
    fx.send(Message::Edit(1, Edit::Secret(TYPED.into())));
    fx.send(Message::Submit);

    let UiAnswer::Form { values, secrets } = taken(&mut pending) else {
        panic!("a form answer");
    };
    assert_eq!(
        values,
        BTreeMap::from([("user".to_owned(), FormValue::Text("root".into()))])
    );
    assert_eq!(secrets.len(), 1, "the empty optional secret is left out");
    assert_eq!(secrets["pw"].expose_secret(), TYPED);
}

#[test]
fn the_checked_count_message_names_the_bounds() {
    assert_eq!(strings::script_prompt_checked(2, None, None), "2 checked");
    assert_eq!(
        strings::script_prompt_checked(2, Some(1), Some(3)),
        "2 checked, choose 1 to 3"
    );
    assert_eq!(
        strings::script_prompt_checked(0, Some(1), None),
        "0 checked, choose at least 1"
    );
    assert_eq!(
        strings::script_prompt_checked(4, None, Some(3)),
        "4 checked, choose at most 3"
    );
}

#[test]
fn a_plan_message_reads_as_heading_steps_and_notes() {
    let message = "The script will:\n1. Open the tab\n2. Send the command\n\nNote: this takes a while\n\nPlain closing words\non two lines\n\n(press Escape to stop)";
    assert_eq!(
        Block::parse(message),
        vec![
            Block::Heading("The script will:".into()),
            Block::Step("1.".into(), "Open the tab".into()),
            Block::Step("2.".into(), "Send the command".into()),
            Block::Note("Note: this takes a while".into()),
            Block::Paragraph("Plain closing words\non two lines".into()),
            Block::Note("(press Escape to stop)".into()),
        ]
    );
}

#[test]
fn a_message_without_structure_stays_paragraphs() {
    assert_eq!(
        Block::parse("Delete it?\n\nThis cannot be undone. Really."),
        vec![
            Block::Paragraph("Delete it?".into()),
            Block::Paragraph("This cannot be undone. Really.".into()),
        ]
    );
    assert!(Block::parse("  \n\n").is_empty());
}
