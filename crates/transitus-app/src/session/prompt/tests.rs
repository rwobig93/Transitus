use transitus_ssh::prompt::PromptField;

use super::credential_entry::EntryMethod;
use super::*;
use crate::session::test_support::bounded;
use crate::session_lock::CredentialName;

fn password_request() -> PromptRequest {
    PromptRequest {
        kind: PromptKind::Password,
        host: "router".into(),
        username: "alice".into(),
        name: "Password".into(),
        instructions: "Password for alice@router".into(),
        fields: vec![PromptField {
            text: "Password: ".into(),
            echo: false,
        }],
        attempt: 1,
    }
}

#[test]
fn long_server_instructions_show_their_first_fifty_lines() {
    let instructions: Vec<String> = (1..=100).map(|n| format!("line {n}")).collect();
    let shown = plain(&instructions.join("\n"));
    let lines: Vec<&str> = shown.lines().collect();
    assert_eq!(lines.len(), MAX_PROMPT_LINES + 1);
    assert_eq!(lines[MAX_PROMPT_LINES - 1], "line 50");
    assert_eq!(lines[MAX_PROMPT_LINES], "\u{2026}");

    let fifty = plain(&instructions[..50].join("\n"));
    assert_eq!(fifty.lines().count(), 50, "fifty lines are shown whole");
}

#[tokio::test]
async fn an_answer_typed_in_the_dialog_reaches_the_waiting_connection() {
    let (hub, mut rx) = PromptHub::new();
    let mut queue = PromptQueue::default();
    let request = password_request();
    let asking = tokio::spawn({
        let hub = hub.clone();
        async move { hub.prompt(&request).await }
    });

    let event = bounded(rx.recv()).await.expect("event");
    assert_eq!(queue.on_hub(event), Outcome::Focus);
    drop(queue.view().expect("dialog shown"));
    queue.update(Message::Input(0, "hunter2".into()));
    queue.update(Message::Submit);

    let PromptResponse::Answers(answers) = bounded(asking).await.expect("task") else {
        panic!("expected answers");
    };
    assert_eq!(answers.len(), 1);
    assert_eq!(answers[0].expose_secret(), "hunter2");
    assert!(queue.is_empty());
}

#[tokio::test]
async fn cancelling_or_closing_the_dialog_cancels_the_prompt() {
    let (hub, mut rx) = PromptHub::new();
    let mut queue = PromptQueue::default();
    let request = password_request();
    let first = tokio::spawn({
        let hub = hub.clone();
        let request = request.clone();
        async move { hub.prompt(&request).await }
    });
    queue.on_hub(bounded(rx.recv()).await.expect("event"));
    queue.update(Message::Cancel);
    assert!(matches!(
        bounded(first).await.expect("task"),
        PromptResponse::Cancelled
    ));

    let second = tokio::spawn({
        let hub = hub.clone();
        async move { hub.prompt(&request).await }
    });
    queue.on_hub(bounded(rx.recv()).await.expect("event"));
    drop(queue);
    assert!(matches!(
        bounded(second).await.expect("task"),
        PromptResponse::Cancelled
    ));
}

#[tokio::test]
async fn a_prompt_the_connection_stops_waiting_for_goes_away() {
    let (hub, mut rx) = PromptHub::new();
    let mut queue = PromptQueue::default();
    let request = PromptRequest {
        kind: PromptKind::Touch {
            device_label: "YubiKey".into(),
        },
        fields: Vec::new(),
        ..password_request()
    };
    let asking = tokio::spawn({
        let hub = hub.clone();
        async move { hub.prompt(&request).await }
    });
    queue.on_hub(bounded(rx.recv()).await.expect("event"));
    assert_eq!(queue.len(), 1);

    // The key was touched: the signer drops the prompt future.
    asking.abort();
    let withdrawn = bounded(rx.recv()).await.expect("withdrawn");
    assert!(matches!(withdrawn, HubEvent::Withdrawn(_)));
    queue.on_hub(withdrawn);

    assert!(queue.is_empty());
}

/// The hub event of a changed host key, produced by a real verifier that knows another key.
async fn changed_key_event() -> HubEvent {
    use transitus_ssh::hostkey::KnownHostsVerifier;
    use transitus_ssh::known_hosts::{HostName, KnownHostsStore};
    use transitus_ssh::russh::keys::ssh_key::Algorithm;
    use transitus_ssh::russh::keys::{PrivateKey, PublicKeyOrCertificate};
    use transitus_ssh::verifier::{HostKeyContext, HostKeyDecision, HostKeyVerifier};

    let dir = tempfile::tempdir().expect("tempdir");
    let store = Arc::new(KnownHostsStore::new(KnownHostsStore::default_path(
        dir.path(),
    )));
    let key = || PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("key");
    let name = HostName::new("router", 22).expect("name");
    store
        .add_host_key(&name, key().public_key().key_data())
        .expect("known key");
    let (hub, mut rx) = PromptHub::new();
    let verifier = KnownHostsVerifier::new(store, Arc::new(hub));
    let context = HostKeyContext {
        host: "router".into(),
        port: 22,
    };
    let presented = PublicKeyOrCertificate::from(key().public_key().clone());
    let decision = bounded(verifier.verify(&context, &presented)).await;
    assert!(matches!(decision, HostKeyDecision::Reject { .. }));
    bounded(rx.recv()).await.expect("changed event")
}

#[tokio::test]
async fn a_changed_host_key_dialog_starts_the_override_only_when_the_policy_allows_it() {
    let mut queue = PromptQueue::default();
    assert_eq!(queue.on_hub(changed_key_event().await), Outcome::Focus);
    drop(queue.view().expect("dialog shown"));
    queue.update(Message::Input(0, "SHA256:typed".into()));
    assert!(matches!(
        queue.update(Message::Override),
        Outcome::Override { .. }
    ));
}

#[tokio::test]
async fn the_host_key_dialogs_are_headed_by_a_window_title() {
    use crate::widgets::annotated::probe::collect;
    use crate::widgets::ui::Part;

    let mut queue = PromptQueue::default();
    assert_eq!(queue.on_hub(changed_key_event().await), Outcome::Focus);
    let titles = collect::<Part, _>(queue.view().expect("dialog shown"));
    assert_eq!(
        titles,
        [Part::WindowTitle(strings::HOSTKEY_CHANGED_TITLE.to_owned())]
    );

    let (event, _decision) = unknown_key().await;
    let mut queue = PromptQueue::default();
    assert_eq!(queue.on_hub(event), Outcome::Focus);
    let titles = collect::<Part, _>(queue.view().expect("dialog shown"));
    assert_eq!(
        titles,
        [Part::WindowTitle(strings::HOSTKEY_UNKNOWN_TITLE.to_owned())]
    );
}

#[tokio::test]
async fn the_policy_leaves_the_changed_host_key_dialog_with_close_only() {
    let mut queue = PromptQueue::default();
    queue.set_forbid_changed_update(true);
    assert_eq!(queue.on_hub(changed_key_event().await), Outcome::Focus);
    // The dialog renders (without the fingerprint entry and the override button) ...
    drop(queue.view().expect("dialog shown"));
    assert_eq!(
        strings::CHANGED_IDENTITY_FORBIDDEN,
        "Your administrator does not allow accepting a changed server identity"
    );
    // ... and a stray override message starts nothing.
    queue.update(Message::Input(0, "SHA256:typed".into()));
    assert_eq!(queue.update(Message::Override), Outcome::Nothing);
    assert_eq!(queue.update(Message::Submit), Outcome::Nothing);
    assert_eq!(queue.len(), 1);
    queue.update(Message::Dismiss);
    assert!(queue.is_empty());
}

#[test]
fn a_username_prompt_hands_back_the_spec_with_the_name() {
    let spec = crate::session::spec::ConnectSpec::quick(
        &crate::panels::session_tree::QuickConnect {
            protocol: crate::panels::session_tree::QuickProtocol::Ssh,
            username: None,
            host: "h".into(),
            port: 22,
            port_typed: true,
        },
        &crate::session::spec::no_profiles(),
        &transitus_core::settings::ProxyMode::System,
    )
    .expect("spec");
    let mut queue = PromptQueue::default();
    let tab = Some(TabId::test(7));
    assert_eq!(queue.ask_username(spec, String::new(), tab), Outcome::Focus);

    assert_eq!(
        queue.update(Message::Submit),
        Outcome::Nothing,
        "empty is refused"
    );
    queue.update(Message::Input(0, " bob ".into()));
    let Outcome::Connect { spec, tab: into } = queue.update(Message::Submit) else {
        panic!("connect");
    };
    assert_eq!(spec.username(), Some("bob"));
    assert_eq!(into, tab);
    assert!(queue.is_empty());
}

#[tokio::test]
async fn each_waiting_prompt_names_its_tab_or_its_host_and_notices_name_none() {
    let spec = crate::session::spec::ConnectSpec::quick(
        &crate::panels::session_tree::QuickConnect {
            protocol: crate::panels::session_tree::QuickProtocol::Ssh,
            username: None,
            host: "h".into(),
            port: 22,
            port_typed: true,
        },
        &crate::session::spec::no_profiles(),
        &transitus_core::settings::ProxyMode::System,
    )
    .expect("spec");
    let (hub, mut rx) = PromptHub::new();
    let mut queue = PromptQueue::default();
    queue.notice("note".into());
    queue.ask_username(spec.clone(), String::new(), None);
    queue.ask_username(spec, String::new(), Some(TabId::test(7)));
    let request = password_request();
    let asking = tokio::spawn(async move { hub.prompt(&request).await });
    queue.on_hub(bounded(rx.recv()).await.expect("event"));

    let askers: Vec<Asker<'_>> = queue.askers().collect();
    assert_eq!(
        askers,
        [
            Asker::Tab(TabId::test(7)),
            Asker::Host {
                host: "router",
                port: None
            }
        ]
    );

    asking.abort();
    let _ = asking.await;
    assert_eq!(
        queue.askers().count(),
        1,
        "a prompt nobody waits for is not waited on"
    );
}

#[test]
fn notices_are_dismissed() {
    let mut queue = PromptQueue::default();
    queue.notice("nope".into());
    drop(queue.view());
    queue.update(Message::Dismiss);
    assert!(queue.is_empty());
}

#[test]
fn typed_answers_never_show_up_in_debug_output() {
    let message = Message::Input(0, "hunter2".into());
    let printed = format!("{message:?}");
    assert!(!printed.contains("hunter2"), "{printed}");
}

/// The typed answers are held in wiping types.
#[test]
fn typed_answers_are_held_in_zeroizing_buffers() {
    fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>(_: &T) {}
    let (reply, _answer) = oneshot::channel();
    let mut queue = PromptQueue::default();
    queue.on_hub(HubEvent::Auth {
        id: 1,
        request: Box::new(password_request()),
        tab: None,
        reply: Reply::new(reply),
    });
    queue.update(Message::Input(0, "hunter2".into()));
    let Some((_, Pending::Auth { answers, .. })) = queue.items.front() else {
        panic!("the auth dialog is first");
    };
    assert_zeroize_on_drop(answers[0].zeroizing());
    assert_eq!(answers[0].as_str(), "hunter2");
}

/// What the input focused `tabs` steps after the first control holds, one typed "x" included.
fn text_in_input(queue: &PromptQueue, tabs: usize) -> String {
    let mut ui = Ui::new(queue.view().expect("dialog shown"));
    ui.focus(PROMPT_INPUT_ID);
    (0..tabs).for_each(|_| ui.tab());
    match ui.type_text("x").into_iter().next() {
        Some(
            Message::Input(_, text)
            | Message::Entry(EntryMessage::Password(text) | EntryMessage::Passphrase(text)),
        ) => text,
        other => panic!("not an edit of a text field: {other:?}"),
    }
}

#[tokio::test]
async fn the_text_given_to_the_input_is_never_the_password() {
    let masked = format!("{}x", "\u{2022}".repeat(7));

    let mut queue = PromptQueue::default();
    let (_asking, _) = ask_sign_in(&mut queue, password_request()).await;
    queue.update(Message::Input(0, "hunter2".into()));
    assert_eq!(text_in_input(&queue, 0), masked, "an authentication answer");

    let mut queue = PromptQueue::default();
    let (_asking, _) = ask_sign_in(&mut queue, sign_in_request(true, true)).await;
    queue.update(Message::Entry(EntryMessage::Password("hunter2".into())));
    assert_eq!(text_in_input(&queue, 0), masked, "a sign-in password");

    queue.update(Message::Entry(EntryMessage::Method(EntryMethod::KeyFile)));
    queue.update(Message::Entry(EntryMessage::Passphrase("hunter2".into())));
    assert_eq!(text_in_input(&queue, 2), masked, "a key passphrase");
}

#[tokio::test]
async fn an_answer_the_server_asks_to_echo_is_shown() {
    let mut request = password_request();
    request.fields[0].echo = true;
    let mut queue = PromptQueue::default();
    let (asking, _) = ask_sign_in(&mut queue, request).await;
    queue.update(Message::Input(0, "alice".into()));

    let edited = text_in_input(&queue, 0);
    assert_eq!(edited, "alicex");
    queue.update(Message::Input(0, edited));
    queue.update(Message::Submit);

    let PromptResponse::Answers(answers) = bounded(asking).await.expect("task") else {
        panic!("expected the answer");
    };
    assert_eq!(answers[0].expose_secret(), "alicex");
}

use iced::keyboard::key::Named;
use transitus_ssh::verifier::HostKeyDecision;

use crate::dialogs::keys::harness::{Ui, press, press_with};

/// The messages as the names they debug-print to.
fn names(messages: &[Message]) -> Vec<String> {
    messages.iter().map(|m| format!("{m:?}")).collect()
}

fn focus_id() -> String {
    Ui::<Message>::named(PROMPT_INPUT_ID)
}

/// A real verifier with an empty known_hosts asks about an unknown host key: the hub event
/// the dialog is built from, and the verifier's decision once the dialog answers.
async fn unknown_key() -> (HubEvent, tokio::task::JoinHandle<HostKeyDecision>) {
    use transitus_ssh::hostkey::KnownHostsVerifier;
    use transitus_ssh::known_hosts::KnownHostsStore;
    use transitus_ssh::russh::keys::ssh_key::Algorithm;
    use transitus_ssh::russh::keys::{PrivateKey, PublicKeyOrCertificate};
    use transitus_ssh::verifier::{HostKeyContext, HostKeyVerifier};

    let dir = tempfile::tempdir().expect("tempdir");
    let store = Arc::new(KnownHostsStore::new(KnownHostsStore::default_path(
        dir.path(),
    )));
    let (hub, mut rx) = PromptHub::new();
    let verifier = KnownHostsVerifier::new(store, Arc::new(hub));
    let key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("key");
    let presented = PublicKeyOrCertificate::from(key.public_key().clone());
    let context = HostKeyContext {
        host: "router".into(),
        port: 22,
    };
    let decision = tokio::spawn(async move {
        let _keep = dir;
        verifier.verify(&context, &presented).await
    });
    (bounded(rx.recv()).await.expect("host key event"), decision)
}

/// Opens an unknown host key dialog, lets `keys` press keys on it, hands what the dialog
/// published back to the queue and returns those messages and the verifier's decision (None
/// while the question is still open).
async fn ask_host_key(
    keys: impl FnOnce(&mut Ui<'_, Message>) -> Vec<Message>,
) -> (Vec<String>, Option<HostKeyDecision>) {
    let (event, decision) = unknown_key().await;
    let mut queue = PromptQueue::default();
    assert_eq!(queue.on_hub(event), Outcome::Focus);
    let sent = {
        let mut ui = Ui::new(queue.view().expect("dialog shown"));
        keys(&mut ui)
    };
    let printed = names(&sent);
    for message in sent {
        queue.update(message);
    }
    if queue.is_empty() {
        (printed, Some(bounded(decision).await.expect("verifier")))
    } else {
        (printed, None)
    }
}

fn rejected(decision: &Option<HostKeyDecision>) -> bool {
    matches!(decision, Some(HostKeyDecision::Reject { .. }))
}

#[tokio::test]
async fn an_unknown_host_key_is_rejected_by_enter_on_the_focused_reject_and_by_escape() {
    // Focus starts on Reject (the id the app focuses), and Enter presses it.
    let (sent, decision) = ask_host_key(|ui| {
        ui.focus(PROMPT_INPUT_ID);
        assert_eq!(ui.focused(), Some(focus_id()));
        assert_eq!(ui.focused_position(), Some(0), "Reject is the first button");
        ui.tap(Named::Enter)
    })
    .await;
    assert_eq!(sent, ["HostKey(Reject)"]);
    assert!(rejected(&decision));

    // Space presses the focused button too.
    let (sent, decision) = ask_host_key(|ui| {
        ui.focus(PROMPT_INPUT_ID);
        ui.tap(Named::Space)
    })
    .await;
    assert_eq!(sent, ["HostKey(Reject)"]);
    assert!(rejected(&decision));

    // Escape rejects with nothing focused and from every button.
    for tabs in [None, Some(0), Some(1), Some(2)] {
        let (sent, decision) = ask_host_key(|ui| {
            if let Some(tabs) = tabs {
                ui.focus(PROMPT_INPUT_ID);
                for _ in 0..tabs {
                    ui.tab();
                }
                assert_eq!(ui.focused_position(), Some(tabs));
            }
            ui.send(&[press(Named::Escape, false)], None)
        })
        .await;
        assert_eq!(sent, ["HostKey(Reject)"], "Escape after {tabs:?} tabs");
        assert!(rejected(&decision));
    }
}

#[tokio::test]
async fn enter_with_nothing_focused_does_nothing_on_an_unknown_host_key() {
    let (sent, decision) = ask_host_key(|ui| {
        assert_eq!(ui.focused_position(), None, "nothing focused yet");
        ui.tap(Named::Enter)
    })
    .await;
    assert!(sent.is_empty(), "published {sent:?}");
    assert_eq!(decision, None, "the question is still open");

    // No Enter default exists to fall back on: only the focused button answers.
    let (event, _decision) = unknown_key().await;
    let mut queue = PromptQueue::default();
    queue.on_hub(event);
    let keys = queue.front_keys().expect("dialog shown");
    assert!(keys.default_message().is_none());
    assert!(keys.cancel_message().is_some(), "Escape still rejects");
}

#[tokio::test]
async fn accepting_an_unknown_host_key_needs_focus_on_an_accept_button_and_a_press() {
    // Reject, Accept once, Accept and store: Tab moves right.
    let (sent, decision) = ask_host_key(|ui| {
        ui.focus(PROMPT_INPUT_ID);
        ui.tab();
        assert_eq!(ui.focused_position(), Some(1));
        ui.tap(Named::Enter)
    })
    .await;
    assert_eq!(sent, ["HostKey(AcceptOnce)"]);
    assert_eq!(decision, Some(HostKeyDecision::Accept));

    let (sent, decision) = ask_host_key(|ui| {
        ui.focus(PROMPT_INPUT_ID);
        ui.tab();
        ui.tab();
        assert_eq!(ui.focused_position(), Some(2));
        ui.tap(Named::Space)
    })
    .await;
    assert_eq!(sent, ["HostKey(AcceptAndStore)"]);
    assert_eq!(decision, Some(HostKeyDecision::Accept));
}

#[tokio::test]
async fn routed_tab_and_shift_tab_cycle_the_unknown_host_key_buttons() {
    use iced::keyboard::Modifiers;

    let tab = || press(Named::Tab, false);
    let shift_tab = || press_with(Named::Tab, Modifiers::SHIFT);
    let (sent, decision) = ask_host_key(|ui| {
        ui.focus(PROMPT_INPUT_ID);
        assert!(ui.send_routed(&[tab()]).is_empty());
        assert_eq!(ui.focused_position(), Some(1), "Accept once");
        assert!(ui.send_routed(&[tab()]).is_empty());
        assert_eq!(ui.focused_position(), Some(2), "Accept and remember");
        assert!(ui.send_routed(&[shift_tab()]).is_empty());
        assert_eq!(ui.focused_position(), Some(1), "back to Accept once");
        assert!(ui.send_routed(&[shift_tab()]).is_empty());
        assert_eq!(ui.focused_position(), Some(0), "back to Reject");
        Vec::new()
    })
    .await;
    assert!(sent.is_empty());
    assert_eq!(decision, None, "tabbing answers nothing");
}

#[tokio::test]
async fn arrows_move_focus_between_the_unknown_host_key_buttons_and_stop_at_the_ends() {
    let right = || press(Named::ArrowRight, false);
    let left = || press(Named::ArrowLeft, false);
    let (sent, decision) = ask_host_key(|ui| {
        ui.focus(PROMPT_INPUT_ID);
        assert!(ui.send_routed(&[left()]).is_empty());
        assert_eq!(ui.focused_position(), Some(0), "no wrap before Reject");
        assert!(ui.send_routed(&[right()]).is_empty());
        assert_eq!(ui.focused_position(), Some(1), "Accept once");
        assert!(ui.send_routed(&[right()]).is_empty());
        assert_eq!(ui.focused_position(), Some(2), "Accept and remember");
        assert!(ui.send_routed(&[right()]).is_empty());
        assert_eq!(ui.focused_position(), Some(2), "no wrap after the last");
        assert!(ui.send_routed(&[left()]).is_empty());
        assert_eq!(ui.focused_position(), Some(1));
        ui.tap(Named::Enter)
    })
    .await;
    assert_eq!(sent, ["HostKey(AcceptOnce)"], "only the focused button");
    assert_eq!(decision, Some(HostKeyDecision::Accept));
}

#[tokio::test]
async fn an_arrow_with_nothing_focused_or_a_chord_moves_nothing() {
    use iced::keyboard::Modifiers;

    let (sent, decision) = ask_host_key(|ui| {
        ui.send_routed(&[press(Named::ArrowRight, false)]);
        assert_eq!(ui.focused_position(), None);
        ui.focus(PROMPT_INPUT_ID);
        ui.send_routed(&[
            press_with(Named::ArrowRight, Modifiers::CTRL),
            press_with(Named::ArrowRight, Modifiers::SHIFT),
        ]);
        assert_eq!(ui.focused_position(), Some(0));
        Vec::new()
    })
    .await;
    assert!(sent.is_empty());
    assert_eq!(decision, None);
}

#[tokio::test]
async fn an_enter_armed_on_one_button_does_not_fire_the_next_after_an_arrow() {
    let (sent, decision) = ask_host_key(|ui| {
        ui.focus(PROMPT_INPUT_ID);
        ui.send_routed(&[
            press(Named::Enter, false),
            press(Named::ArrowRight, false),
            crate::dialogs::keys::harness::release(Named::Enter),
        ])
    })
    .await;
    assert!(sent.is_empty(), "published {sent:?}");
    assert_eq!(decision, None);
}

#[tokio::test]
async fn arrows_in_the_changed_key_field_move_the_caret_and_between_its_buttons_move_focus() {
    let queue = changed_queue("SHA256:typed").await;
    let mut ui = Ui::new(queue.view().expect("dialog"));
    ui.focus(PROMPT_FINGERPRINT_ID);
    ui.send_routed(&[
        press(Named::ArrowLeft, false),
        press(Named::ArrowRight, false),
    ]);
    assert_eq!(ui.focused(), Some(fingerprint_id()), "the caret moved");

    ui.focus(PROMPT_INPUT_ID);
    assert_eq!(ui.focused_position(), Some(1), "Close");
    ui.send_routed(&[press(Named::ArrowRight, false)]);
    assert_eq!(ui.focused_position(), Some(2), "Override");
    ui.send_routed(&[press(Named::ArrowLeft, false)]);
    assert_eq!(ui.focused_position(), Some(1), "Close");
    ui.send_routed(&[press(Named::ArrowLeft, false)]);
    assert_eq!(
        ui.focused_position(),
        Some(1),
        "the field is not in the row"
    );
}

#[tokio::test]
async fn no_amount_of_enter_or_escape_accepts_an_unknown_host_key() {
    // Enter with nothing focused sends nothing at all.
    let (sent, decision) = ask_host_key(|ui| {
        let mut all = ui.tap(Named::Enter);
        all.extend(ui.tap(Named::Enter));
        all
    })
    .await;
    assert!(sent.is_empty(), "published {sent:?}");
    assert_eq!(decision, None);

    // Enter on the initially focused button sends only Reject, and Escape after it too.
    let (sent, decision) = ask_host_key(|ui| {
        ui.focus(PROMPT_INPUT_ID);
        let mut all = ui.tap(Named::Enter);
        all.extend(ui.tap(Named::Enter));
        all.extend(ui.send(&[press(Named::Escape, false)], None));
        all
    })
    .await;
    assert!(!sent.is_empty());
    assert!(sent.iter().all(|m| m == "HostKey(Reject)"), "{sent:?}");
    assert!(rejected(&decision));
}

#[tokio::test]
async fn an_enter_held_down_from_the_previous_dialog_cannot_answer_a_host_key() {
    // The user pressed Enter in the password dialog; the host key dialog appears while it
    // is still down: its repeats and its release arrive here.
    let (sent, decision) = ask_host_key(|ui| {
        ui.focus(PROMPT_INPUT_ID);
        let mut events: Vec<iced::Event> = (0..20).map(|_| press(Named::Enter, true)).collect();
        events.push(crate::dialogs::keys::harness::release(Named::Enter));
        ui.send(&events, None)
    })
    .await;
    assert!(sent.is_empty(), "nothing was answered: {sent:?}");
    assert_eq!(decision, None, "the question is still open");
}

/// The hub event and answer channel of a password prompt with `fields` fields.
async fn auth(request: PromptRequest) -> (PromptQueue, tokio::task::JoinHandle<PromptResponse>) {
    let (hub, mut rx) = PromptHub::new();
    let mut queue = PromptQueue::default();
    let asking = tokio::spawn(async move { hub.prompt(&request).await });
    assert_eq!(
        queue.on_hub(bounded(rx.recv()).await.expect("event")),
        Outcome::Focus
    );
    (queue, asking)
}

#[tokio::test]
async fn a_password_prompt_is_answered_and_cancelled_from_the_keyboard() {
    let (queue, _asking) = auth(password_request()).await;
    let mut ui = Ui::new(queue.view().expect("dialog"));
    ui.focus(PROMPT_INPUT_ID);
    assert_eq!(
        ui.focused(),
        Some(focus_id()),
        "the first field starts focused"
    );
    assert_eq!(
        names(&ui.tap(Named::Enter)),
        ["Submit"],
        "Enter in the field"
    );
    assert_eq!(
        names(&ui.send(&[press(Named::Escape, false)], None)),
        ["Cancel"]
    );

    // Tab goes field, Cancel, Submit; each presses with Enter.
    ui.tab();
    assert_eq!(names(&ui.tap(Named::Enter)), ["Cancel"]);
    ui.tab();
    assert_eq!(names(&ui.tap(Named::Enter)), ["Submit"]);
}

#[tokio::test]
async fn every_field_of_a_multi_field_prompt_is_reachable_with_tab() {
    let request = PromptRequest {
        fields: vec![
            PromptField {
                text: "Old: ".into(),
                echo: false,
            },
            PromptField {
                text: "New: ".into(),
                echo: false,
            },
        ],
        ..password_request()
    };
    let (queue, _asking) = auth(request).await;
    let mut ui = Ui::new(queue.view().expect("dialog"));
    ui.focus(PROMPT_INPUT_ID);
    assert_eq!(ui.focused_position(), Some(0));
    ui.tab();
    assert_eq!(ui.focused_position(), Some(1), "the second field");
    assert_eq!(ui.focused(), None, "it has no id, Tab still gets there");
    assert_eq!(names(&ui.tap(Named::Enter)), ["Submit"]);
}

#[tokio::test]
async fn a_security_key_touch_prompt_focuses_cancel_and_has_no_default() {
    let request = PromptRequest {
        kind: PromptKind::Touch {
            device_label: "YubiKey".into(),
        },
        fields: Vec::new(),
        ..password_request()
    };
    let (queue, _asking) = auth(request).await;
    let mut ui = Ui::new(queue.view().expect("dialog"));
    assert!(
        ui.tap(Named::Enter).is_empty(),
        "nothing to submit, and nothing focused yet"
    );
    ui.focus(PROMPT_INPUT_ID);
    assert_eq!(names(&ui.tap(Named::Enter)), ["Cancel"]);
    assert_eq!(
        names(&ui.send(&[press(Named::Escape, false)], None)),
        ["Cancel"]
    );
}

fn fingerprint_id() -> String {
    Ui::<Message>::named(PROMPT_FINGERPRINT_ID)
}

/// A queue showing a changed host key dialog with `typed` in the fingerprint field.
async fn changed_queue(typed: &str) -> PromptQueue {
    let mut queue = PromptQueue::default();
    assert_eq!(queue.on_hub(changed_key_event().await), Outcome::Focus);
    queue.update(Message::Input(0, typed.into()));
    queue
}

fn escape() -> Vec<iced::Event> {
    vec![press(Named::Escape, false)]
}

#[tokio::test]
async fn a_changed_host_key_dialog_starts_on_close_not_in_the_fingerprint_field() {
    let queue = changed_queue("SHA256:typed").await;
    let mut ui = Ui::new(queue.view().expect("dialog"));
    // The app's focus step asks for this id.
    ui.focus(PROMPT_INPUT_ID);
    assert_eq!(ui.focused(), Some(focus_id()));
    assert_ne!(ui.focused(), Some(fingerprint_id()));
    // Tab order is the field, Close, Override: Close is the second stop.
    assert_eq!(ui.focused_position(), Some(1));
    assert_eq!(names(&ui.tap(Named::Enter)), ["Dismiss"]);
}

#[tokio::test]
async fn escape_dismisses_a_changed_host_key_from_every_focus() {
    let queue = changed_queue("SHA256:typed").await;
    let mut ui = Ui::new(queue.view().expect("dialog"));
    assert_eq!(names(&ui.send(&escape(), None)), ["Dismiss"], "unfocused");
    ui.focus(PROMPT_INPUT_ID);
    assert_eq!(names(&ui.send(&escape(), None)), ["Dismiss"], "from Close");
    ui.tab();
    assert_eq!(ui.focused_position(), Some(2));
    assert_eq!(
        names(&ui.send(&escape(), None)),
        ["Dismiss"],
        "from Override"
    );
    ui.focus(PROMPT_FINGERPRINT_ID);
    assert_eq!(ui.focused(), Some(fingerprint_id()));
    assert_eq!(names(&ui.send(&escape(), None)), ["Dismiss"], "from field");
}

#[tokio::test]
async fn tab_from_close_reaches_override_and_enter_there_overrides_only_with_a_fingerprint() {
    let queue = changed_queue("SHA256:typed").await;
    let mut ui = Ui::new(queue.view().expect("dialog"));
    assert_eq!(ui.focusables().len(), 3, "field, Close and Override");
    ui.focus(PROMPT_INPUT_ID);
    ui.tab();
    assert_eq!(ui.focused_position(), Some(2), "Override follows Close");
    assert_eq!(names(&ui.tap(Named::Enter)), ["Override"]);
    drop(ui);

    // An empty or whitespace-only field leaves Override without a press handler, so it is
    // not a tab stop and Enter after the Tab publishes nothing (not even Dismiss).
    for typed in ["", "   "] {
        let queue = changed_queue(typed).await;
        let mut ui = Ui::new(queue.view().expect("dialog"));
        assert_eq!(
            ui.focusables().len(),
            2,
            "only the field and Close take focus"
        );
        ui.focus(PROMPT_INPUT_ID);
        ui.tab();
        assert!(ui.tap(Named::Enter).is_empty(), "typed {typed:?}");
    }
}

#[tokio::test]
async fn enter_on_override_does_nothing_while_the_override_runs() {
    let mut queue = changed_queue("SHA256:typed").await;
    assert!(matches!(
        queue.update(Message::Override),
        Outcome::Override { .. }
    ));
    let mut ui = Ui::new(queue.view().expect("dialog"));
    ui.focus(PROMPT_INPUT_ID);
    ui.tab();
    assert!(ui.tap(Named::Enter).is_empty(), "busy");
}

#[tokio::test]
async fn shift_tab_from_close_reaches_the_field_where_enter_replaces_nothing() {
    let mut queue = changed_queue("SHA256:typed").await;
    let mut ui = Ui::new(queue.view().expect("dialog"));
    ui.focus(PROMPT_INPUT_ID);
    ui.shift_tab();
    assert_eq!(ui.focused(), Some(fingerprint_id()));
    assert!(
        ui.tap(Named::Enter).is_empty(),
        "the field has no Enter-to-submit"
    );
    // Typing still reaches the field.
    let typed = ui.type_text("x");
    assert_eq!(names(&typed), ["Input(0, <redacted>)"]);
    drop(ui);
    for message in typed {
        queue.update(message);
    }
    let Some((_, Pending::Changed { typed, .. })) = queue.items.front() else {
        panic!("the changed dialog is first");
    };
    assert_eq!(typed, "SHA256:typedx");

    // A Submit (what an Enter-to-submit would send) starts no override.
    assert_eq!(queue.update(Message::Submit), Outcome::Nothing);
}

#[tokio::test]
async fn enter_with_nothing_focused_does_nothing_on_a_changed_host_key() {
    let queue = changed_queue("SHA256:typed").await;
    let mut ui = Ui::new(queue.view().expect("dialog"));
    assert_eq!(ui.focused_position(), None);
    assert!(ui.tap(Named::Enter).is_empty());
    let keys = queue.front_keys().expect("dialog shown");
    assert!(keys.default_message().is_none());
}

#[tokio::test]
async fn under_the_policy_the_changed_host_key_dialog_focuses_close_and_enter_closes_it() {
    let mut queue = PromptQueue::default();
    queue.set_forbid_changed_update(true);
    assert_eq!(queue.on_hub(changed_key_event().await), Outcome::Focus);

    let mut ui = Ui::new(queue.view().expect("dialog"));
    ui.focus(PROMPT_INPUT_ID);
    assert_eq!(ui.focused(), Some(focus_id()));
    assert_eq!(ui.focusables().len(), 1, "Close is the only control");
    assert_eq!(names(&ui.tap(Named::Enter)), ["Dismiss"]);
    assert_eq!(
        names(&ui.send(&[press(Named::Escape, false)], None)),
        ["Dismiss"]
    );
}

#[test]
fn the_username_prompt_submits_with_enter_and_cancels_with_escape() {
    let spec = crate::session::spec::ConnectSpec::quick(
        &crate::panels::session_tree::QuickConnect {
            protocol: crate::panels::session_tree::QuickProtocol::Ssh,
            username: None,
            host: "h".into(),
            port: 22,
            port_typed: true,
        },
        &crate::session::spec::no_profiles(),
        &transitus_core::settings::ProxyMode::System,
    )
    .expect("spec");
    let mut queue = PromptQueue::default();
    assert_eq!(queue.ask_username(spec, "bob".into(), None), Outcome::Focus);

    let mut ui = Ui::new(queue.view().expect("dialog"));
    ui.focus(PROMPT_INPUT_ID);
    assert_eq!(ui.focused(), Some(focus_id()));
    assert_eq!(names(&ui.tap(Named::Enter)), ["Submit"]);
    assert_eq!(
        names(&ui.send(&[press(Named::Escape, false)], None)),
        ["Cancel"]
    );
}

#[test]
fn a_notice_is_dismissed_with_enter_or_escape_and_focuses_ok() {
    let mut queue = PromptQueue::default();
    queue.notice("nope".into());

    let mut ui = Ui::new(queue.view().expect("dialog"));
    ui.focus(PROMPT_INPUT_ID);
    assert_eq!(ui.focused(), Some(focus_id()));
    assert_eq!(names(&ui.tap(Named::Enter)), ["Dismiss"]);
    assert_eq!(
        names(&ui.send(&[press(Named::Escape, false)], None)),
        ["Dismiss"]
    );
}

fn x11_request() -> TrustedX11Request {
    TrustedX11Request {
        host: "dest.example".into(),
        port: 2222,
        warning: transitus_ssh::x11::X11ForwardConfig::TRUSTED_WARNING,
    }
}

/// The question as a connection asks it and the dialog queue that shows it; the handle
/// resolves to the answer the connection gets (false when the dialog went away).
async fn x11_question() -> (PromptQueue, tokio::task::JoinHandle<bool>) {
    let (hub, mut rx) = PromptHub::new();
    let mut queue = PromptQueue::default();
    let asking = tokio::spawn(async move { hub.confirm_trusted_x11(&x11_request()).await });
    assert_eq!(
        queue.on_hub(bounded(rx.recv()).await.expect("event")),
        Outcome::Focus
    );
    (queue, asking)
}

/// Opens the dialog, lets `keys` press keys on it and hands the messages to the queue.
async fn ask_x11(
    keys: impl FnOnce(&mut Ui<'_, Message>) -> Vec<Message>,
) -> (Vec<String>, Option<bool>) {
    let (mut queue, asking) = x11_question().await;
    let sent = {
        let mut ui = Ui::new(queue.view().expect("dialog shown"));
        keys(&mut ui)
    };
    let printed = names(&sent);
    for message in sent {
        queue.update(message);
    }
    if queue.is_empty() {
        (printed, Some(bounded(asking).await.expect("connection")))
    } else {
        (printed, None)
    }
}

#[test]
fn the_trusted_x11_warning_shown_is_the_engines() {
    assert_eq!(
        strings::EDITOR_X11_TRUSTED_WARNING,
        transitus_ssh::x11::X11ForwardConfig::TRUSTED_WARNING
    );
    assert_eq!(x11_request().warning, strings::EDITOR_X11_TRUSTED_WARNING);
    let title = strings::trusted_x11_title("dest.example", 2222);
    assert_eq!(title, "Allow trusted X11 forwarding to dest.example:2222?");
}

#[tokio::test]
async fn the_trusted_x11_dialog_starts_on_do_not_forward_and_enter_denies() {
    let (sent, answer) = ask_x11(|ui| {
        ui.focus(PROMPT_INPUT_ID);
        assert_eq!(ui.focused(), Some(focus_id()));
        assert_eq!(ui.focused_position(), Some(0), "Do not forward is first");
        assert_eq!(ui.focusables().len(), 2, "no remember checkbox");
        ui.tap(Named::Enter)
    })
    .await;
    assert_eq!(sent, ["TrustedX11(false)"]);
    assert_eq!(answer, Some(false));
}

#[tokio::test]
async fn escape_denies_trusted_x11_from_every_focus() {
    for tabs in [None, Some(0), Some(1)] {
        let (sent, answer) = ask_x11(|ui| {
            if let Some(tabs) = tabs {
                ui.focus(PROMPT_INPUT_ID);
                for _ in 0..tabs {
                    ui.tab();
                }
                assert_eq!(ui.focused_position(), Some(tabs));
            }
            ui.send(&escape(), None)
        })
        .await;
        assert_eq!(sent, ["TrustedX11(false)"], "Escape after {tabs:?} tabs");
        assert_eq!(answer, Some(false));
    }
}

#[tokio::test]
async fn forwarding_trusted_x11_needs_focus_on_its_button_and_a_deliberate_press() {
    let (sent, answer) = ask_x11(|ui| {
        ui.focus(PROMPT_INPUT_ID);
        ui.tab();
        assert_eq!(ui.focused_position(), Some(1));
        ui.tap(Named::Enter)
    })
    .await;
    assert_eq!(sent, ["TrustedX11(true)"]);
    assert_eq!(answer, Some(true));

    // Enter with nothing focused has no default to fall back on.
    let (sent, answer) = ask_x11(|ui| ui.tap(Named::Enter)).await;
    assert!(sent.is_empty(), "published {sent:?}");
    assert_eq!(answer, None);
    let (queue, _asking) = x11_question().await;
    let keys = queue.front_keys().expect("dialog shown");
    assert!(keys.default_message().is_none());
    assert!(keys.cancel_message().is_some(), "Escape still denies");
}

#[tokio::test]
async fn an_enter_held_down_cannot_answer_the_trusted_x11_question() {
    let (sent, answer) = ask_x11(|ui| {
        ui.focus(PROMPT_INPUT_ID);
        let mut events: Vec<iced::Event> = (0..20).map(|_| press(Named::Enter, true)).collect();
        events.push(crate::dialogs::keys::harness::release(Named::Enter));
        ui.send(&events, None)
    })
    .await;
    assert!(sent.is_empty(), "nothing was answered: {sent:?}");
    assert_eq!(answer, None, "the question is still open");

    // Even a Tab to the forward button and a held key do not press it.
    let (sent, answer) = ask_x11(|ui| {
        ui.focus(PROMPT_INPUT_ID);
        ui.tab();
        let events: Vec<iced::Event> = (0..20).map(|_| press(Named::Enter, true)).collect();
        ui.send(&events, None)
    })
    .await;
    assert!(sent.is_empty(), "nothing was answered: {sent:?}");
    assert_eq!(answer, None);
}

#[tokio::test]
async fn closing_the_dialog_or_losing_the_connection_denies_trusted_x11() {
    let (queue, asking) = x11_question().await;
    drop(queue);
    assert!(!bounded(asking).await.expect("connection"));

    // A connection that stops waiting (its time ran out) takes the dialog away.
    let (hub, mut rx) = PromptHub::new();
    let mut queue = PromptQueue::default();
    let request = x11_request();
    let waited = tokio::time::timeout(
        std::time::Duration::from_millis(50),
        hub.confirm_trusted_x11(&request),
    );
    let (answer, event) = tokio::join!(waited, bounded(rx.recv()));
    assert!(answer.is_err(), "nobody answered");
    queue.on_hub(event.expect("question"));
    let withdrawn = bounded(rx.recv()).await.expect("withdrawn");
    assert!(matches!(withdrawn, HubEvent::Withdrawn(_)));
    queue.on_hub(withdrawn);
    assert!(queue.is_empty());
}

#[tokio::test]
async fn trusted_x11_questions_of_two_connections_are_answered_one_at_a_time() {
    let (hub, mut rx) = PromptHub::new();
    let mut queue = PromptQueue::default();
    let ask = |host: &str| {
        let hub = hub.clone();
        let request = TrustedX11Request {
            host: host.into(),
            ..x11_request()
        };
        tokio::spawn(async move { hub.confirm_trusted_x11(&request).await })
    };
    let first = ask("one.example");
    queue.on_hub(bounded(rx.recv()).await.expect("first"));
    let second = ask("two.example");
    queue.on_hub(bounded(rx.recv()).await.expect("second"));
    assert_eq!(queue.len(), 2);

    queue.update(Message::TrustedX11(true));
    assert!(bounded(first).await.expect("first"));
    assert_eq!(queue.len(), 1, "the other question is still open");
    queue.update(Message::TrustedX11(false));
    assert!(!bounded(second).await.expect("second"));
}

#[tokio::test]
async fn a_new_kind_of_dialog_does_not_inherit_focus_from_the_one_before() {
    // A host key dialog with Reject focused, replaced by the next dialog in the queue.
    let (event, _decision) = unknown_key().await;
    let mut queue = PromptQueue::default();
    queue.on_hub(event);
    queue.notice("next".into());

    let mut ui = Ui::new(queue.view().expect("dialog"));
    ui.focus(PROMPT_INPUT_ID);
    let cache = ui.into_cache();
    queue.update(Message::HostKey(HostKeyPromptResponse::Reject));
    let mut ui = Ui::rebuild(queue.view().expect("notice"), cache);
    assert_eq!(
        ui.focused(),
        None,
        "the notice's OK button starts unfocused until the app focuses it"
    );
    assert!(ui.tap(Named::Space).is_empty());
}

#[tokio::test]
async fn the_host_key_dialog_names_an_inherited_login_and_only_then() {
    let note = "This connection will sign in with a stored credential inherited from Ops";
    for sign_in in [None, Some(note.to_owned())] {
        let (event, _decision) = unknown_key().await;
        let HubEvent::HostKey {
            id,
            request,
            tab,
            sign_in: none,
            reply,
        } = event
        else {
            panic!("not a host key question");
        };
        assert_eq!(none, None, "asked outside a noted verifier");
        let mut queue = PromptQueue::default();
        queue.on_hub(HubEvent::HostKey {
            id,
            request,
            tab,
            sign_in: sign_in.clone(),
            reply,
        });
        let texts = crate::credential_origin::probe::texts(queue.view().expect("dialog shown"));
        assert_eq!(
            texts.iter().any(|line| line == note),
            sign_in.is_some(),
            "{texts:?}"
        );
    }
}

#[test]
fn a_notice_from_a_connection_is_shown_and_waits_for_nobody() {
    let (hub, mut rx) = PromptHub::new();
    hub.notice("the credential was not used".into());
    let mut queue = PromptQueue::default();
    queue.on_hub(rx.try_recv().expect("a notice"));
    assert_eq!(queue.showing(), Some(Showing::Other));
    assert_eq!(queue.front_owner(), Some(FrontOwner::Unbound));
    assert_eq!(queue.askers().count(), 0);
    queue.update(Message::Dismiss);
    assert!(queue.is_empty());
}

#[tokio::test]
async fn a_host_without_the_certificate_of_its_ca_is_accepted_only_after_the_confirmation() {
    use transitus_ssh::hostkey::HostKeyFingerprint;
    use transitus_ssh::russh::keys::PrivateKey;
    use transitus_ssh::russh::keys::ssh_key::Algorithm;

    let (event, decision) = unknown_key().await;
    let HubEvent::HostKey {
        id,
        mut request,
        tab,
        sign_in,
        reply,
    } = event
    else {
        panic!("not a host key question");
    };
    let ca = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("key");
    let ca = HostKeyFingerprint::from_key(ca.public_key());
    request.covering_cas = vec![ca];
    let mut queue = PromptQueue::default();
    queue.on_hub(HubEvent::HostKey {
        id,
        request,
        tab,
        sign_in,
        reply,
    });
    let texts = crate::credential_origin::probe::texts(queue.view().expect("dialog shown"));
    assert!(
        texts
            .iter()
            .any(|line| line.contains(&ca.to_string()) && line.contains("router port 22")),
        "{texts:?}"
    );

    queue.update(Message::HostKey(HostKeyPromptResponse::AcceptOnce));
    assert_eq!(queue.len(), 1, "no answer before the confirmation");
    queue.update(Message::HostKeyConfirmed(true));
    queue.update(Message::HostKeyConfirmed(false));
    queue.update(Message::HostKey(HostKeyPromptResponse::AcceptAndStore));
    assert_eq!(queue.len(), 1, "the confirmation was cleared again");
    queue.update(Message::HostKeyConfirmed(true));
    queue.update(Message::HostKey(HostKeyPromptResponse::AcceptOnce));
    assert!(queue.is_empty());
    assert_eq!(
        bounded(decision).await.expect("task"),
        HostKeyDecision::Accept
    );
}

#[tokio::test]
async fn rejecting_a_host_without_the_certificate_of_its_ca_needs_no_confirmation() {
    let (event, decision) = unknown_key().await;
    let HubEvent::HostKey {
        id,
        mut request,
        tab,
        sign_in,
        reply,
    } = event
    else {
        panic!("not a host key question");
    };
    request.covering_cas = vec![request.fingerprint];
    let mut queue = PromptQueue::default();
    queue.on_hub(HubEvent::HostKey {
        id,
        request,
        tab,
        sign_in,
        reply,
    });
    queue.update(Message::HostKey(HostKeyPromptResponse::Reject));
    assert!(queue.is_empty());
    assert!(matches!(
        bounded(decision).await.expect("task"),
        HostKeyDecision::Reject { .. }
    ));
}

fn sign_in_request(password: bool, key_file: bool) -> PromptRequest {
    PromptRequest {
        kind: PromptKind::SignIn { password, key_file },
        name: "Sign in".into(),
        instructions: "Sign in as alice@router".into(),
        ..password_request()
    }
}

/// Asks `request` through a fresh hub and puts it on `queue`; returns the waiting answer and
/// the prompt's id.
async fn ask_sign_in(
    queue: &mut PromptQueue,
    request: PromptRequest,
) -> (tokio::task::JoinHandle<PromptResponse>, PromptId) {
    let (hub, mut rx) = PromptHub::new();
    let asking = tokio::spawn(async move { hub.prompt(&request).await });
    let event = bounded(rx.recv()).await.expect("event");
    let HubEvent::Auth { id, .. } = &event else {
        panic!("not an authentication prompt");
    };
    let id = *id;
    queue.on_hub(event);
    (asking, id)
}

#[tokio::test]
async fn a_password_typed_at_the_sign_in_prompt_is_its_answer() {
    let mut queue = PromptQueue::default();
    let (asking, _) = ask_sign_in(&mut queue, sign_in_request(true, true)).await;
    drop(queue.view().expect("dialog shown"));

    queue.update(Message::Entry(EntryMessage::Password("hunter2".into())));
    queue.update(Message::Submit);

    let PromptResponse::Answers(answers) = bounded(asking).await.expect("task") else {
        panic!("expected the password");
    };
    assert_eq!(answers[0].expose_secret(), "hunter2");
    assert!(queue.key_history().paths().is_empty());
}

#[tokio::test]
async fn a_key_file_chosen_at_the_sign_in_prompt_is_its_answer_and_is_remembered_without_its_passphrase()
 {
    let mut queue = PromptQueue::default();
    let (asking, _) = ask_sign_in(&mut queue, sign_in_request(true, true)).await;

    queue.update(Message::Entry(EntryMessage::Method(EntryMethod::KeyFile)));
    drop(queue.view().expect("key file fields shown"));
    queue.update(Message::Entry(EntryMessage::KeyPath(
        " /keys/id_work ".into(),
    )));
    queue.update(Message::Entry(EntryMessage::Passphrase(
        "open sesame".into(),
    )));
    queue.update(Message::Submit);

    let PromptResponse::KeyFile(answer) = bounded(asking).await.expect("task") else {
        panic!("expected the key file");
    };
    assert_eq!(answer.path, PathBuf::from("/keys/id_work"));
    assert_eq!(
        answer
            .passphrase
            .as_ref()
            .map(|p| p.expose_secret().as_str()),
        Some("open sesame")
    );
    assert_eq!(queue.key_history().paths(), ["/keys/id_work"]);
    assert!(queue.is_empty());
}

#[tokio::test]
async fn the_key_file_choice_waits_for_a_path_and_sends_no_empty_passphrase() {
    let mut queue = PromptQueue::default();
    let (asking, _) = ask_sign_in(&mut queue, sign_in_request(false, true)).await;

    // Only a key is taken: the key file fields are shown from the start.
    queue.update(Message::Entry(EntryMessage::KeyPath("   ".into())));
    queue.update(Message::Submit);
    assert_eq!(queue.len(), 1, "nothing to sign in with yet");

    queue.update(Message::Entry(EntryMessage::KeyPath(
        "/keys/id_plain".into(),
    )));
    queue.update(Message::Submit);
    let PromptResponse::KeyFile(answer) = bounded(asking).await.expect("task") else {
        panic!("expected the key file");
    };
    assert!(answer.passphrase.is_none());
}

#[tokio::test]
async fn a_key_picked_in_the_file_dialog_reaches_its_prompt_behind_another() {
    let mut queue = PromptQueue::default();
    let (first, _) = ask_sign_in(&mut queue, password_request()).await;
    let (second, id) = ask_sign_in(&mut queue, sign_in_request(true, true)).await;
    assert!(
        queue
            .key_file_request(id)
            .is_some_and(|request| request.kind == crate::import_export::picker::PickKind::OpenFile)
    );

    queue.update(Message::KeyPicked(id, Some(PathBuf::from("/keys/picked"))));
    queue.update(Message::Input(0, "pw".into()));
    queue.update(Message::Submit);
    assert!(matches!(
        bounded(first).await.expect("task"),
        PromptResponse::Answers(_)
    ));
    queue.update(Message::Submit);

    let PromptResponse::KeyFile(answer) = bounded(second).await.expect("task") else {
        panic!("the picked key switched the prompt to the key file");
    };
    assert_eq!(answer.path, PathBuf::from("/keys/picked"));
    assert!(queue.key_file_request(id).is_none(), "the prompt is gone");
}

#[tokio::test]
async fn the_key_file_used_last_is_filled_in_and_missing_ones_are_not_offered() {
    let dir = tempfile::tempdir().expect("tempdir");
    let kept = dir.path().join("id_kept");
    std::fs::write(&kept, b"key").expect("write");
    let kept = kept.to_string_lossy().into_owned();
    let mut history = KeyFileHistory::open(dir.path());
    history.record(&kept);
    history.record(&dir.path().join("id_gone").to_string_lossy());
    let mut queue = PromptQueue::default();
    queue.set_key_history(history);
    let (asking, _) = ask_sign_in(&mut queue, sign_in_request(true, true)).await;

    queue.update(Message::Entry(EntryMessage::Method(EntryMethod::KeyFile)));
    queue.update(Message::Submit);

    let PromptResponse::KeyFile(answer) = bounded(asking).await.expect("task") else {
        panic!("expected the key file");
    };
    assert_eq!(
        answer.path,
        PathBuf::from(&kept),
        "the existing one, not the newer missing one"
    );
}

#[test]
fn sign_in_messages_never_print_what_was_typed() {
    let printed = format!(
        "{:?} {:?}",
        Message::Entry(EntryMessage::Passphrase("open sesame".into())),
        Message::Entry(EntryMessage::KeyPath("/home/alice/.ssh/id_work".into()))
    );
    assert!(
        !printed.contains("sesame") && !printed.contains("alice"),
        "{printed}"
    );
}

/// An unlocked vault holding one password credential.
fn vault_with_password() -> (
    tempfile::TempDir,
    Arc<std::sync::Mutex<transitus_vault::Vault>>,
    transitus_core::model::CredentialRef,
) {
    let dir = tempfile::tempdir().expect("vault folder");
    let kek =
        transitus_vault::MasterPasswordKek::for_tests(Secret::new("pw".to_owned())).expect("kek");
    let mut vault = transitus_vault::Vault::create(dir.path(), &kek).expect("vault");
    let entry = transitus_vault::VaultEntry::new(transitus_vault::EntryKind::Password(
        Secret::new("hunter2".to_owned()),
    ));
    vault.put_entry(&entry).expect("credential");
    (dir, Arc::new(std::sync::Mutex::new(vault)), entry.id)
}

fn account_request(user: &str) -> PromptRequest {
    PromptRequest {
        kind: PromptKind::Account,
        username: user.into(),
        name: "Sign in".into(),
        instructions: String::new(),
        fields: vec![
            PromptField {
                text: "User name".into(),
                echo: true,
            },
            PromptField {
                text: "Password".into(),
                echo: false,
            },
        ],
        ..password_request()
    }
}

#[tokio::test]
async fn a_saved_credential_chosen_at_the_sign_in_prompt_is_its_answer() {
    let (_dir, vault, id) = vault_with_password();
    let mut queue = PromptQueue::default();
    queue.set_vault(VaultSlot::filled(vault));
    let (asking, _) = ask_sign_in(&mut queue, sign_in_request(true, true)).await;

    queue.update(Message::Entry(EntryMessage::Method(EntryMethod::Saved)));
    drop(queue.view().expect("the saved credentials are shown"));
    queue.update(Message::Submit);
    assert_eq!(queue.len(), 1, "nothing is chosen yet, so nothing is sent");
    queue.update(Message::Entry(EntryMessage::Saved(id)));
    queue.update(Message::Submit);

    let PromptResponse::Credential(chosen) = bounded(asking).await.expect("task") else {
        panic!("expected the saved credential");
    };
    assert_eq!(chosen, id);
    assert!(queue.is_empty());
}

#[tokio::test]
async fn without_a_vault_the_sign_in_prompt_has_no_saved_choice() {
    let mut queue = PromptQueue::default();
    let (asking, _) = ask_sign_in(&mut queue, sign_in_request(true, true)).await;

    queue.update(Message::Entry(EntryMessage::Method(EntryMethod::Saved)));
    queue.update(Message::Entry(EntryMessage::Password("hunter2".into())));
    queue.update(Message::Submit);

    let PromptResponse::Answers(answers) = bounded(asking).await.expect("task") else {
        panic!("the password is still the choice");
    };
    assert_eq!(answers[0].expose_secret(), "hunter2");
}

#[tokio::test]
async fn the_account_prompt_answers_the_user_name_it_starts_with_and_the_password() {
    let mut queue = PromptQueue::default();
    let (asking, _) = ask_sign_in(&mut queue, account_request("bob")).await;
    drop(queue.view().expect("dialog shown"));

    queue.update(Message::Entry(EntryMessage::Password("pw".into())));
    queue.update(Message::Submit);

    let PromptResponse::Answers(answers) = bounded(asking).await.expect("task") else {
        panic!("expected the user name and the password");
    };
    let answers: Vec<_> = answers.iter().map(Secret::expose_secret).collect();
    assert_eq!(answers, ["bob", "pw"]);
}

#[tokio::test]
async fn the_account_prompt_takes_an_edited_user_name_and_needs_one() {
    let mut queue = PromptQueue::default();
    let (asking, _) = ask_sign_in(&mut queue, account_request("bob")).await;

    queue.update(Message::Entry(EntryMessage::Username("  ".into())));
    queue.update(Message::Entry(EntryMessage::Password("pw".into())));
    queue.update(Message::Submit);
    assert_eq!(queue.len(), 1, "a blank user name waits");
    queue.update(Message::Entry(EntryMessage::Username(" carol ".into())));
    queue.update(Message::Submit);

    let PromptResponse::Answers(answers) = bounded(asking).await.expect("task") else {
        panic!("expected the user name and the password");
    };
    assert_eq!(answers[0].expose_secret(), "carol");
}

#[tokio::test]
async fn a_saved_credential_chosen_at_the_account_prompt_is_its_answer() {
    let (_dir, vault, id) = vault_with_password();
    let mut queue = PromptQueue::default();
    queue.set_vault(VaultSlot::filled(vault));
    let (asking, _) = ask_sign_in(&mut queue, account_request("bob")).await;

    queue.update(Message::Entry(EntryMessage::Method(EntryMethod::Saved)));
    queue.update(Message::Entry(EntryMessage::Saved(id)));
    queue.update(Message::Submit);

    assert!(matches!(
        bounded(asking).await.expect("task"),
        PromptResponse::Credential(chosen) if chosen == id
    ));
}

#[test]
fn the_saved_choice_lists_every_credential_of_an_unlocked_vault_and_hints_while_locked() {
    let (_dir, vault, password) = vault_with_password();
    let key =
        transitus_vault::VaultEntry::new(transitus_vault::EntryKind::KeyFileRef("/keys/id".into()));
    vault
        .lock()
        .expect("vault")
        .put_entry(&key)
        .expect("credential");

    assert!(
        SavedCredentials::of(None).is_none(),
        "no vault, no saved choice"
    );
    let Some(SavedCredentials::Available(names)) = SavedCredentials::of(Some(vault.as_ref()))
    else {
        panic!("an unlocked vault lists its credentials");
    };
    let ids: Vec<_> = names.iter().map(|name| name.id).collect();
    assert!(
        ids.contains(&password) && ids.contains(&key.id),
        "the kind is sealed, so no credential is filtered out"
    );

    vault.lock().expect("vault").lock();
    assert!(matches!(
        SavedCredentials::of(Some(vault.as_ref())),
        Some(SavedCredentials::Locked)
    ));
}

#[tokio::test]
async fn a_locked_sign_in_prompt_offers_unlock() {
    let (_dir, vault, _) = vault_with_password();
    vault.lock().expect("vault").lock();
    for request in [sign_in_request(true, true), account_request("bob")] {
        let mut queue = PromptQueue::default();
        queue.set_vault(VaultSlot::filled(vault.clone()));
        let (_asking, _) = ask_sign_in(&mut queue, request).await;
        queue.update(Message::Entry(EntryMessage::Method(EntryMethod::Saved)));

        let mut ui = Ui::new(queue.view().expect("dialog shown"));
        ui.tab();
        ui.tab();
        assert_eq!(names(&ui.tap(Named::Enter)), ["Unlock"]);
    }
}

#[tokio::test]
async fn unlocking_fills_the_saved_list_and_keeps_typed_text() {
    let (_dir, vault, id) = vault_with_password();
    vault.lock().expect("vault").lock();
    let mut queue = PromptQueue::default();
    queue.set_vault(VaultSlot::filled(vault));
    // Also a prompt that waits behind another one is filled.
    queue.notice("first".into());
    let (asking, _) = ask_sign_in(&mut queue, sign_in_request(true, true)).await;
    queue.refresh_saved(&SavedCredentials::Available(vec![CredentialName::new(
        id, None,
    )]));
    queue.update(Message::Dismiss);
    queue.update(Message::Entry(EntryMessage::Password("hunter2".into())));
    queue.update(Message::Entry(EntryMessage::Method(EntryMethod::Saved)));
    let lists = |queue: &PromptQueue| {
        let mut ui = Ui::new(queue.view().expect("dialog shown"));
        ui.focus(PROMPT_INPUT_ID);
        ui.focused().is_some()
    };
    assert!(lists(&queue), "the list is there to choose from");

    queue.refresh_saved(&SavedCredentials::Locked);
    assert!(!lists(&queue), "and gone once the vault is locked again");

    queue.update(Message::Entry(EntryMessage::Method(EntryMethod::Password)));
    queue.update(Message::Submit);
    let PromptResponse::Answers(answers) = bounded(asking).await.expect("task") else {
        panic!("expected the typed password");
    };
    assert_eq!(answers[0].expose_secret(), "hunter2");
}

#[test]
fn copy_returns_the_whole_notice_and_keeps_it_open() {
    let text = "The server said:\n  access denied  ".to_owned();
    let mut queue = PromptQueue::default();
    queue.notice(text.clone());

    let outcome = queue.update(Message::CopyNotice);

    assert!(matches!(outcome, Outcome::Copy(copied) if copied == text));
    assert!(!queue.is_empty());
}

#[test]
fn enter_still_dismisses_a_notice() {
    let mut queue = PromptQueue::default();
    queue.notice("nope".into());
    queue.update(Message::Submit);
    assert!(queue.is_empty());
}
