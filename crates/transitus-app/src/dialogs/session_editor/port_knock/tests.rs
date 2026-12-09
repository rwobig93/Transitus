//! Tests of the Port knocking group: the draft, its limits, the rows in both editors and the
//! profile mode round trip.

use std::path::Path;

use iced::advanced::widget::operation::text_input::TextInput;
use iced::advanced::widget::{Id, Operation};
use iced::keyboard::key::Named;
use iced::{Element, Rectangle};
use transitus_core::model::{
    ConnectThroughOverrides, FolderId, FtpProtocolProfile, MAX_KNOCK_DELAY_MS,
    MAX_KNOCK_TOTAL_DELAY_MS, ProtocolConfig, ProtocolProfileId, ProxyRef, RdpProtocolProfile,
    ScpProtocolProfile, SerialProtocolProfile, SftpProtocolProfile, SshConnectionOverrides,
    SshProtocolProfile, TelnetProtocolProfile, VncProtocolProfile,
};
use transitus_core::profiles::{ProfileStore, Profiles};
use transitus_core::settings::LockedFields;
use transitus_term::session_log::SessionLogPolicy;

use super::super::form::{Rejected, SessionForm};
use super::super::general::JumpDraft;
use super::super::profile_mode::ProfileUnits;
use super::super::protocol_tabs::{self, ProtocolForms, ProtocolKind, blank_config};
use super::super::store::test_support::{ssh_session, store_with};
use super::super::store::{EditorContext, EditorError, EditorStore};
use super::*;
use crate::dialogs::keys::harness::Ui;
use crate::panels::focus_probe::Probe;

/// The text and the text fields of a view.
#[derive(Default)]
struct Seen {
    texts: Vec<String>,
    inputs: Vec<String>,
}

impl Operation for Seen {
    fn text(&mut self, _: Option<&Id>, _: Rectangle, text: &str) {
        self.texts.push(text.to_owned());
    }

    fn text_input(&mut self, _: Option<&Id>, _: Rectangle, state: &mut dyn TextInput) {
        self.inputs.push(state.text().to_owned());
    }

    fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
        operate(self);
    }
}

fn seen(view: Element<'_, Message>) -> Seen {
    let mut seen = Seen::default();
    Probe::new(view).operate(&mut seen);
    seen
}

fn tab_view<'a>(
    form: &'a SessionForm,
    context: &EditorContext,
    errors: &[FormError],
) -> Element<'a, Message> {
    protocol_tabs::view(&FieldView::new(form, errors), form, context)
}

fn tab(form: &SessionForm, context: &EditorContext, errors: &[FormError]) -> Seen {
    seen(tab_view(form, context, errors))
}

fn step(port: u16, protocol: KnockProtocol, delay_ms: u32) -> KnockStep {
    KnockStep {
        port,
        protocol,
        delay_ms,
    }
}

fn custom() -> KnockSequence {
    KnockSequence(vec![
        step(7123, KnockProtocol::Tcp, 4567),
        step(8123, KnockProtocol::Udp, 0),
    ])
}

fn row(port: &str, delay: &str) -> KnockRow {
    KnockRow {
        port: port.to_owned(),
        protocol: KnockProtocol::Tcp,
        delay: delay.to_owned(),
    }
}

fn applied(form: &KnockForm, mut options: SshSessionOptions) -> SshSessionOptions {
    form.apply(&mut options, &FieldPolicy::default());
    options
}

fn with_knock(knock: Option<KnockSequence>) -> SshSessionOptions {
    SshSessionOptions {
        knock,
        ..SshSessionOptions::default()
    }
}

fn edit(form: &mut SessionForm, edit: KnockEdit) {
    form.edit(Edit::Protocol(ProtocolEdit::Ssh(SshEdit::Knock(edit))))
        .expect("editable");
}

fn context_in(dir: &Path) -> EditorContext {
    EditorStore::open(dir)
        .expect("open")
        .load_data(None, None)
        .expect("load")
        .context
}

fn session_form(kind: ProtocolKind, profile: Option<ProtocolProfileId>) -> SessionForm {
    let mut session = ssh_session("core", FolderId::random(), "10.0.0.1");
    session.protocol = blank_config(kind);
    session.protocol_profile = profile;
    SessionForm::from_session(&session, FieldPolicy::default())
}

fn caption(value: &str, source: &str) -> String {
    format!("Inherited: {value} (from {source})")
}

fn blank_ssh() -> transitus_core::model::SshSessionConfig {
    blank_config(ProtocolKind::Ssh).ssh().expect("ssh").clone()
}

#[test]
fn the_draft_round_trips_each_state_of_the_stored_sequence() {
    for stored in [None, Some(KnockSequence::default()), Some(custom())] {
        let form = KnockForm::from_stored(stored.as_ref());

        assert_eq!(form.stored(), stored);
        assert_eq!(applied(&form, SshSessionOptions::default()).knock, stored);
        assert_eq!(form.problems(), []);
    }
    assert_eq!(KnockForm::from_stored(None).mode(), KnockMode::Inherit);
    assert_eq!(
        KnockForm::from_stored(Some(&KnockSequence::default())).mode(),
        KnockMode::NoKnock
    );
    let shown = KnockForm::from_stored(Some(&custom()));
    assert_eq!(shown.mode(), KnockMode::Custom);
    assert_eq!(shown.rows()[0], row("7123", "4567"));
    assert_eq!(shown.rows()[1].protocol, KnockProtocol::Udp);
}

#[test]
fn an_untouched_draft_stores_nothing_and_keeps_a_stored_sequence_as_it_is() {
    let untouched = KnockForm::default();
    assert!(applied(&untouched, SshSessionOptions::default()).is_default());

    // A stored sequence the limits refuse is kept while nobody edits it.
    let long = KnockSequence(vec![step(7000, KnockProtocol::Tcp, 0); 17]);
    let options = with_knock(Some(long));
    let form = KnockForm::from_stored(options.knock.as_ref());
    assert_eq!(
        form.problems(),
        [KnockProblem::Sequence(KnockError::TooManySteps { max: 16 })]
    );
    assert_eq!(applied(&form, options.clone()), options);
}

#[test]
fn no_knock_over_an_inherited_sequence_stores_the_empty_list_and_a_reset_stores_nothing() {
    let mut form = KnockForm::default();
    form.edit(KnockEdit::NoKnock);

    let saved = applied(&form, SshSessionOptions::default());

    assert_eq!(saved.knock, Some(KnockSequence::default()));
    form.reset();
    assert_eq!(applied(&form, saved).knock, None);
}

#[test]
fn a_custom_sequence_starts_from_the_inherited_one_else_from_one_new_step() {
    let mut from_inherited = KnockForm::default();
    from_inherited.edit(KnockEdit::Custom(custom()));
    assert_eq!(from_inherited, KnockForm::from_stored(Some(&custom())));

    let mut from_none = KnockForm::NoKnock;
    from_none.edit(KnockEdit::Custom(KnockSequence::default()));
    assert_eq!(from_none, KnockForm::Custom(vec![row("", "100")]));
    assert_eq!(
        from_none.rows()[0].protocol,
        KnockProtocol::Tcp,
        "a new step starts at TCP with 100 ms"
    );

    let mut typed = KnockForm::Custom(vec![row("9000", "5")]);
    typed.edit(KnockEdit::Custom(custom()));
    assert_eq!(
        typed,
        KnockForm::Custom(vec![row("9000", "5")]),
        "typed rows stay"
    );

    typed.edit(KnockEdit::NoKnock);
    assert_eq!(typed.rows(), [], "the rows go with the custom state");
}

#[test]
fn steps_are_added_removed_edited_and_moved_and_the_add_stops_at_sixteen() {
    let mut form = KnockForm::default();
    form.edit(KnockEdit::Add);
    form.edit(KnockEdit::Add);
    form.edit(KnockEdit::Row(0, RowEdit::Port("1000".into())));
    form.edit(KnockEdit::Row(1, RowEdit::Port("2000".into())));
    form.edit(KnockEdit::Row(1, RowEdit::Protocol(KnockProtocol::Udp)));
    form.edit(KnockEdit::Row(1, RowEdit::Delay("0".into())));
    let ports = |form: &KnockForm| -> Vec<String> {
        form.rows().iter().map(|row| row.port.clone()).collect()
    };
    assert_eq!(ports(&form), ["1000", "2000"]);

    form.edit(KnockEdit::Up(1));
    assert_eq!(ports(&form), ["2000", "1000"]);
    form.edit(KnockEdit::Down(1));
    form.edit(KnockEdit::Up(0));
    assert_eq!(ports(&form), ["2000", "1000"], "the ends stay");
    form.edit(KnockEdit::Down(0));
    assert_eq!(ports(&form), ["1000", "2000"]);
    assert_eq!(
        form.stored(),
        Some(KnockSequence(vec![
            step(1000, KnockProtocol::Tcp, 100),
            step(2000, KnockProtocol::Udp, 0),
        ]))
    );

    form.edit(KnockEdit::Remove(0));
    assert_eq!(ports(&form), ["2000"]);
    form.edit(KnockEdit::Remove(0));
    assert_eq!(form.problems(), [KnockProblem::NoSteps]);

    for _ in 0..20 {
        form.edit(KnockEdit::Add);
    }
    assert_eq!(form.rows().len(), MAX_KNOCK_STEPS);
    assert!(!form.can_add());
}

#[test]
fn each_invalid_sequence_is_reported_with_its_step_and_is_not_saved() {
    let steps =
        |delays: &[&str]| KnockForm::Custom(delays.iter().map(|d| row("7000", d)).collect());
    let seventeen =
        KnockForm::from_stored(Some(&KnockSequence(vec![
            step(7000, KnockProtocol::Tcp, 0);
            17
        ])));
    let cases = [
        (
            KnockForm::Custom(vec![row("", "0")]),
            vec![KnockProblem::Port { step: 1 }],
        ),
        (
            KnockForm::Custom(vec![row("7000", "0"), row("http", "0")]),
            vec![KnockProblem::Port { step: 2 }],
        ),
        (
            KnockForm::Custom(vec![row("65536", "0")]),
            vec![KnockProblem::Port { step: 1 }],
        ),
        (
            KnockForm::Custom(vec![row("7000", "0"), row("0", "0")]),
            vec![KnockProblem::Sequence(KnockError::ZeroPort { step: 2 })],
        ),
        (
            KnockForm::Custom(vec![row("7000", "soon")]),
            vec![KnockProblem::Delay { step: 1 }],
        ),
        (
            KnockForm::Custom(vec![row("7000", "10001")]),
            vec![KnockProblem::Sequence(KnockError::StepDelay {
                step: 1,
                max: MAX_KNOCK_DELAY_MS,
            })],
        ),
        (
            steps(&["10000"; 7]),
            vec![KnockProblem::Sequence(KnockError::TotalDelay {
                max: MAX_KNOCK_TOTAL_DELAY_MS,
            })],
        ),
        (
            seventeen,
            vec![KnockProblem::Sequence(KnockError::TooManySteps {
                max: MAX_KNOCK_STEPS,
            })],
        ),
        (KnockForm::Custom(Vec::new()), vec![KnockProblem::NoSteps]),
        (
            KnockForm::Custom(vec![row("", "0"), row("0", "0")]),
            vec![KnockProblem::Port { step: 1 }],
        ),
    ];
    for (form, expected) in cases {
        assert_eq!(form.problems(), expected, "{form:?}");
        let stored = with_knock(Some(custom()));
        assert_eq!(
            applied(&form, stored.clone()),
            stored,
            "{form:?} is not saved"
        );
        let mut errors = Vec::new();
        form.validate(&FieldPolicy::default(), &mut errors);
        assert_eq!(
            errors,
            expected
                .iter()
                .map(|problem| FormError::new(FieldId::SshPortKnock, ErrorKind::Knock(*problem)))
                .collect::<Vec<_>>()
        );
    }
    assert_eq!(
        steps(&["", "10000", "10000", "10000", "10000", "10000", "10000"]).problems(),
        [],
        "an empty pause is none"
    );
}

#[test]
fn the_save_names_the_step_and_never_shows_the_port() {
    let form = KnockForm::Custom(vec![row("48213", "0"), row("0", "0")]);
    let [problem] = form.problems()[..] else {
        panic!("one problem: {:?}", form.problems());
    };

    let text = strings::editor_error(&EditorError::Invalid(FormError::new(
        FieldId::SshPortKnock,
        ErrorKind::Knock(problem),
    )));

    assert!(text.contains("step 2"), "{text}");
    assert!(!text.contains("48213"), "{text}");
    let whole = strings::knock_row_error(KnockProblem::NoSteps);
    assert!(!whole.starts_with("Port knock step"), "{whole}");
}

#[test]
fn the_words_for_the_limits_follow_the_model() {
    let words = |error| strings::knock_problem(KnockProblem::Sequence(error));
    assert!(words(KnockError::StepDelay { step: 1, max: 0 }).contains("10,000"));
    assert_eq!(MAX_KNOCK_DELAY_MS, 10_000);
    assert!(words(KnockError::TotalDelay { max: 0 }).contains("60,000"));
    assert_eq!(MAX_KNOCK_TOTAL_DELAY_MS, 60_000);
    assert!(words(KnockError::TooManySteps { max: 0 }).contains("16"));
    assert_eq!(MAX_KNOCK_STEPS, 16);
}

#[test]
fn the_drafts_hide_the_ports_from_debug() {
    let form = KnockForm::from_stored(Some(&custom()));
    let edit = KnockEdit::Row(0, RowEdit::Port("7123".into()));
    let text = format!("{form:?} {edit:?} {:?}", KnockEdit::Custom(custom()));
    assert!(!text.contains("7123") && !text.contains("8123"), "{text}");
    assert!(!text.contains("4567"), "{text}");
}

#[test]
fn a_locked_sequence_keeps_the_stored_value_and_is_not_validated() {
    let policy = FieldPolicy::locking([FieldId::SshPortKnock]);
    let mut session = ssh_session("core", FolderId::random(), "10.0.0.1");
    session.protocol.ssh_mut().expect("ssh").options.knock = Some(custom());
    let mut form = SessionForm::from_session(&session, policy.clone());

    assert_eq!(
        form.edit(Edit::Protocol(ProtocolEdit::Ssh(SshEdit::Knock(
            KnockEdit::NoKnock
        )))),
        Err(Rejected(FieldId::SshPortKnock))
    );
    assert_eq!(
        form.edit(Edit::inherit(FieldId::SshPortKnock)),
        Err(Rejected(FieldId::SshPortKnock))
    );
    let mut forms = ProtocolForms::from_config(&session.protocol);
    forms.edit(ProtocolEdit::Ssh(SshEdit::Knock(KnockEdit::Row(
        0,
        RowEdit::Port("bad".into()),
    ))));
    // The draft is not the stored sequence and is invalid, and the lock still wins.
    assert_eq!(forms.validate(ProtocolKind::Ssh, &policy), []);
    let mut config = session.protocol.clone();
    forms.apply(&mut config, &policy);
    assert_eq!(config, session.protocol);
}

#[test]
fn sftp_and_scp_sessions_write_the_sequence_and_keep_the_ssh_only_options() {
    for wrap in [
        ProtocolConfig::Sftp,
        ProtocolConfig::Scp,
        ProtocolConfig::Ssh,
    ] {
        let mut stored = blank_ssh();
        stored.transfer_mode = Some(transitus_core::model::TransferMode::Scp);
        stored.options.agent_forwarding = Some(true);
        let config = wrap(stored.clone());
        let mut forms = ProtocolForms::from_config(&config);
        assert_eq!(forms.ssh.knock, KnockForm::Inherit);

        // Untouched, the stored session is unchanged by a save.
        let mut untouched = config.clone();
        forms.apply(&mut untouched, &FieldPolicy::default());
        assert_eq!(untouched, config);

        forms.edit(ProtocolEdit::Ssh(SshEdit::Knock(KnockEdit::Custom(
            custom(),
        ))));
        let kind = ProtocolKind::of(&config);
        assert_eq!(forms.validate(kind, &FieldPolicy::default()), []);
        let mut saved = config.clone();
        forms.apply(&mut saved, &FieldPolicy::default());

        let saved = saved.ssh().expect("ssh").clone();
        assert_eq!(saved.options.knock, Some(custom()), "{kind:?}");
        assert_eq!(saved.transfer_mode, stored.transfer_mode, "{kind:?}");
        assert_eq!(saved.options.agent_forwarding, Some(true), "{kind:?}");
        let reopened = ProtocolForms::from_config(&wrap(saved));
        assert_eq!(reopened.ssh.knock, KnockForm::from_stored(Some(&custom())));
    }
}

#[test]
fn a_session_with_a_sequence_saves_it_unchanged_through_every_ssh_family_form() {
    for wrap in [
        ProtocolConfig::Sftp,
        ProtocolConfig::Scp,
        ProtocolConfig::Ssh,
    ] {
        let mut stored = blank_ssh();
        stored.options.knock = Some(custom());
        let config = wrap(stored);
        let forms = ProtocolForms::from_config(&config);

        let mut saved = config.clone();
        forms.apply(&mut saved, &FieldPolicy::default());

        assert_eq!(saved, config);
    }
}

#[test]
fn the_ssh_tab_has_forwarding_and_port_knocking_sections() {
    use crate::widgets::annotated::probe::collect;
    use crate::widgets::ui::Part;

    let (dir, _store) = store_with(&[], &[]);
    let context = context_in(dir.path());
    let form = session_form(ProtocolKind::Ssh, None);

    let parts = collect::<Part, _>(tab_view(&form, &context, &[]));

    for group in [
        strings::EDITOR_SECTION_FORWARDING,
        strings::EDITOR_SECTION_PORT_KNOCKING,
    ] {
        assert!(
            parts.contains(&Part::Collapsible(group.to_owned(), true)),
            "{group}: {parts:?}"
        );
    }
}

#[test]
fn the_group_shows_the_inherited_sequence_read_only_with_its_source() {
    let (dir, _store) = store_with(&[], &[]);
    let profile = SshProtocolProfile {
        ssh: SshConnectionOverrides {
            knock: Some(custom()),
            ..SshConnectionOverrides::default()
        },
        ..SshProtocolProfile::empty("Gate".into())
    };
    ProfileStore::<SshProtocolProfile>::open(dir.path())
        .expect("open")
        .save(&profile)
        .expect("save");
    let context = context_in(dir.path());
    let mut named = session_form(ProtocolKind::Ssh, Some(profile.id));
    named.set_parents(context.parents.clone());

    let shown = tab(&named, &context, &[]);

    assert!(
        shown
            .texts
            .contains(&strings::EDITOR_SECTION_PORT_KNOCKING.to_owned())
    );
    assert!(
        shown
            .texts
            .contains(&strings::EDITOR_LABEL_KNOCK.to_owned())
    );
    assert!(
        shown.texts.contains(&caption("2 steps", "Gate")),
        "{:?}",
        shown.texts
    );
    for (index, step) in custom().steps().iter().enumerate() {
        assert!(
            shown
                .texts
                .contains(&strings::knock_step_line(index + 1, step)),
            "{:?}",
            shown.texts
        );
    }
    assert!(
        !shown
            .texts
            .contains(&strings::EDITOR_RESET_INHERITED.to_owned())
    );
    assert!(!shown.texts.contains(&strings::EDITOR_KNOCK_ADD.to_owned()));

    Profiles::<SshProtocolProfile>::open(dir.path())
        .expect("open")
        .set_default(Some(profile.id))
        .expect("default");
    let context = context_in(dir.path());
    let mut by_default = session_form(ProtocolKind::Ssh, None);
    by_default.set_parents(context.parents.clone());
    let source = strings::editor_protocol_profile_default_named("Gate");
    assert!(
        tab(&by_default, &context, &[])
            .texts
            .contains(&caption("2 steps", &source))
    );

    let plain = session_form(ProtocolKind::Sftp, None);
    let shown = tab(&plain, &EditorContext::default(), &[]);
    assert!(
        shown
            .texts
            .contains(&caption("No knock", strings::EDITOR_SOURCE_BUILTIN))
    );
    assert!(shown.texts.contains(&strings::EDITOR_KNOCK_NONE.to_owned()));
}

#[test]
fn a_set_sequence_offers_the_reset_and_shows_its_steps_as_typed() {
    let context = EditorContext::default();
    let mut form = session_form(ProtocolKind::Ssh, None);
    let inherited = caption("No knock", strings::EDITOR_SOURCE_BUILTIN);
    let reset = strings::EDITOR_RESET_INHERITED.to_owned();
    assert!(tab(&form, &context, &[]).texts.contains(&inherited));

    edit(&mut form, KnockEdit::NoKnock);
    let off = tab(&form, &context, &[]);
    assert!(!off.texts.contains(&inherited));
    assert!(off.texts.contains(&reset));
    assert!(
        off.texts
            .contains(&strings::EDITOR_KNOCK_OFF_NOTE.to_owned())
    );

    edit(&mut form, KnockEdit::Custom(custom()));
    let steps = tab(&form, &context, &[]);
    assert!(steps.texts.contains(&reset));
    assert!(steps.texts.contains(&strings::EDITOR_KNOCK_ADD.to_owned()));
    assert!(steps.texts.contains(&strings::knock_step_title(2)));
    for typed in ["7123", "4567", "8123", "0"] {
        assert!(
            steps.inputs.contains(&typed.to_owned()),
            "{typed}: {:?}",
            steps.inputs
        );
    }

    form.edit(Edit::inherit(FieldId::SshPortKnock))
        .expect("reset");
    assert!(tab(&form, &context, &[]).texts.contains(&inherited));
    let saved = form.new_session_record();
    assert_eq!(saved.protocol.ssh().expect("ssh").options.knock, None);
}

#[test]
fn a_problem_shows_under_its_own_step_and_the_whole_sequence_under_the_list() {
    let context = EditorContext::default();
    let mut form = session_form(ProtocolKind::Ssh, None);
    edit(&mut form, KnockEdit::Add);
    edit(&mut form, KnockEdit::Add);
    edit(&mut form, KnockEdit::Row(1, RowEdit::Port("7000".into())));
    let policy = FieldPolicy::default();
    let errors = form.protocols().validate(ProtocolKind::Ssh, &policy);
    assert_eq!(errors.len(), 1);

    let shown = tab(&form, &context, &errors);

    let wanted = strings::knock_problem(KnockProblem::Port { step: 1 }).to_owned();
    assert_eq!(
        shown.texts.iter().filter(|text| **text == wanted).count(),
        1
    );

    edit(&mut form, KnockEdit::Row(0, RowEdit::Port("7000".into())));
    edit(&mut form, KnockEdit::Row(0, RowEdit::Delay("10000".into())));
    edit(&mut form, KnockEdit::Row(1, RowEdit::Delay("10000".into())));
    for _ in 0..5 {
        edit(&mut form, KnockEdit::Add);
        let last = form.protocols().ssh.knock.rows().len() - 1;
        edit(
            &mut form,
            KnockEdit::Row(last, RowEdit::Port("7000".into())),
        );
        edit(
            &mut form,
            KnockEdit::Row(last, RowEdit::Delay("10000".into())),
        );
    }
    let errors = form.protocols().validate(ProtocolKind::Ssh, &policy);
    let [error] = errors[..] else {
        panic!("one problem: {errors:?}");
    };
    assert_eq!(
        error.kind,
        ErrorKind::Knock(KnockProblem::Sequence(KnockError::TotalDelay {
            max: 60_000
        }))
    );
    let shown = tab(&form, &context, &errors);
    assert!(
        shown
            .texts
            .contains(&strings::form_error(error.kind).to_owned())
    );
}

#[test]
fn sixteen_steps_say_why_there_is_no_more_room_and_the_add_button_does_nothing() {
    let context = EditorContext::default();
    let mut form = session_form(ProtocolKind::Ssh, None);
    for _ in 0..MAX_KNOCK_STEPS {
        edit(&mut form, KnockEdit::Add);
    }
    let shown = tab(&form, &context, &[]);
    assert!(
        shown
            .texts
            .contains(&strings::editor_knock_limit(MAX_KNOCK_STEPS))
    );

    let taps = Probe::new(tab_view(&form, &context, &[])).activate_each(Named::Space);

    let add = format!("{:?}", message(KnockEdit::Add));
    assert!(!taps.iter().flatten().any(|sent| format!("{sent:?}") == add));
}

#[test]
fn tab_reaches_every_control_of_the_group_and_each_sends_its_edit() {
    let context = EditorContext::default();
    let stops = |form: &SessionForm| Ui::new(tab_view(form, &context, &[])).focusables().len();
    let mut form = session_form(ProtocolKind::Ssh, None);
    let inheriting = stops(&form);
    edit(&mut form, KnockEdit::Custom(custom()));
    let own = stops(&form);
    // The reset, then per step the port, the protocol and the pause (and the move and remove
    // buttons the step can use), and the add button.
    assert!(own > inheriting + 1 + 2 * 3, "{inheriting} -> {own}");

    let taps = Probe::new(tab_view(&form, &context, &[])).activate_each(Named::Space);

    let sent: Vec<String> = taps.iter().flatten().map(|m| format!("{m:?}")).collect();
    for wanted in [
        KnockEdit::Add,
        KnockEdit::Remove(0),
        KnockEdit::Remove(1),
        KnockEdit::Up(1),
        KnockEdit::Down(0),
    ] {
        let wanted = format!("{:?}", message(wanted));
        assert!(sent.contains(&wanted), "{wanted} in {sent:?}");
    }
    let reset = format!("{:?}", Message::Edit(Edit::inherit(FieldId::SshPortKnock)));
    assert!(sent.contains(&reset), "{reset} in {sent:?}");
}

#[test]
fn the_note_about_a_hop_shows_for_an_own_or_inherited_hop_and_not_for_a_direct_connection() {
    let (dir, _store) = store_with(&[], &[]);
    let hop = ProxyChoice::Via(ProxyRef::http("proxy.lab", 3128, None));
    let profile = SshProtocolProfile {
        connect_through: ConnectThroughOverrides {
            connect_through: Some(hop.clone()),
        },
        ..SshProtocolProfile::empty("Behind".into())
    };
    ProfileStore::<SshProtocolProfile>::open(dir.path())
        .expect("open")
        .save(&profile)
        .expect("save");
    let sftp_profile = SftpProtocolProfile {
        connect_through: ConnectThroughOverrides {
            connect_through: profile.connect_through.connect_through.clone(),
        },
        ..SftpProtocolProfile::empty("Behind".into())
    };
    ProfileStore::<SftpProtocolProfile>::open(dir.path())
        .expect("open")
        .save(&sftp_profile)
        .expect("save");
    let context = context_in(dir.path());
    let note = strings::EDITOR_KNOCK_NOT_SENT_VIA_HOP.to_owned();
    let notes = |form: &SessionForm| tab(form, &context, &[]).texts.contains(&note);

    let direct = session_form(ProtocolKind::Ssh, None);
    assert!(!notes(&direct), "direct");

    let mut session = ssh_session("core", FolderId::random(), "10.0.0.1");
    session.protocol.ssh_mut().expect("ssh").proxy = Some(hop);
    let own = SessionForm::from_session(&session, FieldPolicy::default());
    assert!(notes(&own), "an own proxy");

    let mut inherited = session_form(ProtocolKind::Ssh, Some(profile.id));
    inherited.set_parents(context.parents.clone());
    assert!(notes(&inherited), "an inherited hop");

    let mut sftp = session_form(ProtocolKind::Sftp, Some(sftp_profile.id));
    sftp.set_parents(context.parents.clone());
    assert!(notes(&sftp), "SFTP follows its own profile");

    let mut cancelled = session_form(ProtocolKind::Ssh, Some(profile.id));
    cancelled.set_parents(context.parents.clone());
    cancelled.edit(Edit::Jump(JumpDraft::None)).expect("direct");
    assert!(!notes(&cancelled), "directly, over an inherited hop");
}

/// The unit round trips through the profile form; untouched writes nothing.
fn profile_round_trip<P: ProfileUnits + Clone + PartialEq + std::fmt::Debug>(empty: P) {
    let kind = empty.protocol();
    let mut copy = empty.clone();
    let mut form = SessionForm::for_profile(&empty, FieldPolicy::default());
    form.write_profile(&mut copy);
    assert_eq!(copy, empty, "{kind:?}: untouched writes nothing");

    edit(&mut form, KnockEdit::Custom(custom()));
    form.write_profile(&mut copy);
    assert_eq!(copy.ssh().expect("ssh").knock, Some(custom()), "{kind:?}");
    let reopened = SessionForm::for_profile(&copy, FieldPolicy::default());
    assert_eq!(
        reopened.protocols().ssh.knock,
        KnockForm::from_stored(Some(&custom())),
        "{kind:?}"
    );

    edit(&mut form, KnockEdit::NoKnock);
    form.write_profile(&mut copy);
    assert_eq!(
        copy.ssh().expect("ssh").knock,
        Some(KnockSequence::default())
    );

    form.edit(Edit::inherit(FieldId::SshPortKnock))
        .expect("reset");
    form.write_profile(&mut copy);
    assert_eq!(copy, empty, "{kind:?}: a reset unsets the unit");
}

#[test]
fn the_ssh_sftp_and_scp_profiles_edit_the_sequence() {
    profile_round_trip(SshProtocolProfile::empty("S".into()));
    profile_round_trip(SftpProtocolProfile::empty("F".into()));
    profile_round_trip(ScpProtocolProfile::empty("C".into()));
}

#[test]
fn only_the_ssh_sftp_and_scp_profile_editors_show_the_group() {
    fn shows<P: ProfileUnits>(profile: &P) -> bool {
        let form = SessionForm::for_profile(profile, FieldPolicy::default());
        let shown = tab(&form, &EditorContext::default(), &[]);
        shown
            .texts
            .contains(&strings::EDITOR_SECTION_PORT_KNOCKING.to_owned())
    }
    assert!(shows(&SshProtocolProfile::empty("a".into())));
    assert!(shows(&SftpProtocolProfile::empty("a".into())));
    assert!(shows(&ScpProtocolProfile::empty("a".into())));
    assert!(!shows(&TelnetProtocolProfile::empty("a".into())));
    assert!(!shows(&RdpProtocolProfile::empty("a".into())));
    assert!(!shows(&VncProtocolProfile::empty("a".into())));
    assert!(!shows(&FtpProtocolProfile::empty("a".into())));
    assert!(!shows(&SerialProtocolProfile::empty("a".into())));
}

#[test]
fn a_forbidden_knock_shows_the_lock_and_the_stored_sequence_read_only() {
    let locked = LockedFields {
        ssh_port_knocking: true,
        ..LockedFields::default()
    };
    let policy = FieldPolicy::from_settings(&locked, SessionLogPolicy::unrestricted());
    let mut session = ssh_session("core", FolderId::random(), "10.0.0.1");
    session.protocol.ssh_mut().expect("ssh").options.knock = Some(custom());
    let context = EditorContext::default();

    let shown = tab(&SessionForm::from_session(&session, policy), &context, &[]);

    assert!(shown.texts.contains(&strings::LOCKED_BADGE.to_owned()));
    assert!(shown.texts.contains(&strings::knock_summary(2)));
    assert!(!shown.texts.contains(&strings::EDITOR_KNOCK_ADD.to_owned()));
    let typed = |seen: &Seen| {
        ["7123", "4567", "8123", "0"]
            .into_iter()
            .filter(|value| seen.inputs.iter().any(|input| input == value))
            .count()
    };
    assert_eq!(typed(&shown), 0, "no step can be typed: {:?}", shown.inputs);

    let free = tab(
        &SessionForm::from_session(&session, FieldPolicy::default()),
        &context,
        &[],
    );
    assert!(!free.texts.contains(&strings::LOCKED_BADGE.to_owned()));
    assert_eq!(
        typed(&free),
        4,
        "a port and a pause for each step: {:?}",
        free.inputs
    );
}
