use tokio::sync::oneshot;
use transitus_core::model::{RdpMonitorChoice, RdpSecurity};
use transitus_rdp::{CertificateInfo, Fingerprint};

use super::*;
use crate::rdp_session::RdpKey;

fn target() -> RdpTarget {
    RdpTarget {
        key: RdpKey::Quick {
            host: "win".into(),
            port: 3389,
            username: None,
        },
        title: "win".into(),
        host: "win".into(),
        port: 3389,
        security: RdpSecurity::Nla,
        credential: None,
        scale_percent: None,
        connect: transitus_core::model::ConnectAttemptsSettings::RDP,
        chain: None,
        tab_title: Default::default(),
        folder: None,
        action_bar: true,
        bar_position: Default::default(),
        inherited_login: None,
        gateway: None,
        one_time: None,
    }
}

fn certificate(problem: TrustProblem) -> UntrustedCertificate {
    UntrustedCertificate {
        info: CertificateInfo {
            endpoint: "win:3389".into(),
            fingerprint: Fingerprint::of(b"new"),
            subject: "CN=win\x1b[31m".into(),
            issuer: "CN=win".into(),
            not_after: "2030".into(),
        },
        problem,
        role: transitus_rdp::CertificateRole::Server,
    }
}

fn ask(problem: TrustProblem) -> (TrustAsk, oneshot::Receiver<TrustDecision>) {
    let (tx, rx) = oneshot::channel();
    (
        TrustAsk {
            certificate: certificate(problem),
            reply: TrustReply::new(tx),
            tab: TabId::test(1),
            sign_in: None,
        },
        rx,
    )
}

#[test]
fn a_notice_offers_copy_which_returns_its_text_and_keeps_it_open() {
    let text = "The gateway said:\n  access denied  ".to_owned();
    let mut queue = PromptQueue::default();
    queue.notice(text.clone());
    let mut ui = crate::dialogs::keys::harness::Ui::new(queue.view().expect("notice"));
    assert_eq!(ui.focusables().len(), 2, "Copy and OK");
    ui.tab();
    let sent = ui.tap(iced::keyboard::key::Named::Space);
    drop(ui);

    let [Message::CopyNotice] = &sent[..] else {
        panic!("Copy comes first: {sent:?}");
    };
    let outcome = queue.update(Message::CopyNotice);

    assert!(matches!(outcome, Outcome::Copy(copied) if copied == text));
    assert!(!queue.is_empty());
}

#[test]
fn the_account_dialog_needs_a_user_name_and_hands_over_the_password_once() {
    let mut queue = PromptQueue::default();
    queue.ask_account(
        AccountRequest {
            target: target(),
            tab: None,
            needs_password: true,
            card_sign_in: false,
            gateway: None,
            passwords: VaultPasswords::default(),
        },
        String::new(),
        MonitorPicker::new(Vec::new(), &RdpMonitorChoice::default()),
        None,
    );
    assert!(matches!(queue.update(Message::Submit), Outcome::None));
    queue.update(Message::Username(r" CORP\alice ".into()));
    queue.update(Message::Entry(
        crate::session::prompt::EntryMessage::Password("hunter2".into()),
    ));

    let Outcome::Connect {
        username, password, ..
    } = queue.update(Message::Submit)
    else {
        panic!("a complete account connects");
    };
    assert_eq!(username, r"CORP\alice");
    assert_eq!(password.expect("typed").expose_secret(), "hunter2");
    assert!(queue.is_empty());
}

#[test]
fn the_gateway_account_is_asked_apart_from_the_servers_and_needs_its_own_user_name() {
    let mut queue = PromptQueue::default();
    queue.ask_account(
        AccountRequest {
            target: target(),
            tab: None,
            needs_password: false,
            card_sign_in: false,
            gateway: Some(GatewayAsk {
                endpoint: "gw.example.com:443".into(),
                username: String::new(),
            }),
            passwords: VaultPasswords::default(),
        },
        r"CORP\alice".into(),
        MonitorPicker::new(Vec::new(), &RdpMonitorChoice::default()),
        None,
    );
    assert!(queue.view().is_some());
    assert!(
        matches!(queue.update(Message::Submit), Outcome::None),
        "the gateway user name is missing"
    );
    queue.update(Message::GatewayUsername(r" CORP\gw-alice ".into()));
    queue.update(Message::GatewayPassword("gateway-secret".into()));
    let printed = format!("{:?}", Message::GatewayPassword("gateway-secret".into()));
    assert!(!printed.contains("gateway-secret"), "{printed}");

    let Outcome::Connect {
        username,
        password,
        gateway,
        ..
    } = queue.update(Message::Submit)
    else {
        panic!("a complete account connects");
    };
    assert_eq!(username, r"CORP\alice");
    assert!(
        password.is_none(),
        "the server password comes from the vault"
    );
    let gateway = gateway.expect("the typed gateway account");
    assert_eq!(gateway.account(), r"CORP\gw-alice");
    assert_eq!(gateway.password(), "gateway-secret");
    assert!(!format!("{gateway:?}").contains("gateway-secret"));
}

/// An account dialog that asks only for the RD Gateway account.
fn gateway_queue() -> PromptQueue {
    let mut queue = PromptQueue::default();
    queue.ask_account(
        AccountRequest {
            target: target(),
            tab: None,
            needs_password: false,
            card_sign_in: false,
            gateway: Some(GatewayAsk {
                endpoint: "gw.example.com:443".into(),
                username: "gw-alice".into(),
            }),
            passwords: VaultPasswords::default(),
        },
        "alice".into(),
        MonitorPicker::new(Vec::new(), &RdpMonitorChoice::default()),
        None,
    );
    queue
}

/// A security key PIN question and the answer it waits for.
fn pin_queue() -> (PromptQueue, oneshot::Receiver<Option<Secret<String>>>) {
    let (tx, rx) = oneshot::channel();
    let mut queue = PromptQueue::default();
    queue.ask_webauthn_pin(PinAsk {
        tab: TabId::test(1),
        session: "win".into(),
        rp_id: "login.example.com".into(),
        retries: 7,
        purpose: PinPurpose::Ceremony,
        reply: Reply::new(tx),
    });
    (queue, rx)
}

#[test]
fn the_text_given_to_the_input_is_never_the_password() {
    let masked = format!("{}x", "\u{2022}".repeat(6));

    let mut queue = gateway_queue();
    queue.update(Message::GatewayPassword("secret".into()));
    let mut ui = Ui::new(queue.view().expect("dialog"));
    ui.focus(INPUT_ID);
    ui.tab();
    ui.tab();
    let [Message::GatewayPassword(text)] = &ui.type_text("x")[..] else {
        panic!("an edit of the gateway password");
    };
    assert_eq!(*text, masked);

    let (mut queue, _answer) = pin_queue();
    queue.update(Message::Pin("246810".into()));
    let mut ui = Ui::new(queue.view().expect("dialog"));
    ui.focus(INPUT_ID);
    let [Message::Pin(text)] = &ui.type_text("x")[..] else {
        panic!("an edit of the PIN");
    };
    assert_eq!(*text, masked);
}

#[test]
fn the_answer_holds_the_typed_gateway_password_and_pin() {
    let mut queue = gateway_queue();
    queue.update(Message::GatewayPassword("gateway-secret".into()));
    let Outcome::Connect {
        gateway: Some(gateway),
        ..
    } = queue.update(Message::Submit)
    else {
        panic!("a complete account connects");
    };
    assert_eq!(gateway.password(), "gateway-secret");

    let (mut queue, mut answer) = pin_queue();
    queue.update(Message::Pin("246810".into()));
    queue.update(Message::Submit);
    let pin = answer.try_recv().expect("answered").expect("a PIN");
    assert_eq!(pin.expose_secret(), "246810");
}

#[test]
fn a_gateway_certificate_question_says_it_is_the_gateways() {
    let mut unknown = certificate(TrustProblem::Unknown {
        reason: "self-signed".into(),
    });
    unknown.role = transitus_rdp::CertificateRole::Gateway;
    let Presented::Unknown(shown) = question(&unknown, None, false).presented else {
        panic!("an unknown certificate");
    };
    assert_eq!(shown.title, strings::RDP_GATEWAY_CERT_UNKNOWN_TITLE);
    assert!(
        shown.lines[0].starts_with("The RD Gateway win:3389 presented"),
        "{:?}",
        shown.lines
    );

    let mut changed = certificate(TrustProblem::Changed {
        pinned: Fingerprint::of(b"old"),
    });
    changed.role = transitus_rdp::CertificateRole::Gateway;
    let Presented::Changed(shown) = question(&changed, None, false).presented else {
        panic!("a changed certificate");
    };
    assert_eq!(
        shown.title,
        strings::rdp_gateway_cert_changed_title("win:3389")
    );

    let server = certificate(TrustProblem::Unknown {
        reason: "self-signed".into(),
    });
    let Presented::Unknown(shown) = question(&server, None, false).presented else {
        panic!("an unknown certificate");
    };
    assert_eq!(shown.title, strings::RDP_CERT_UNKNOWN_TITLE);
}

/// The typed password is never printed.
#[test]
fn the_typed_password_never_shows_up_in_debug_output() {
    let printed = format!(
        "{:?}",
        Message::Entry(crate::session::prompt::EntryMessage::Password(
            "hunter2".into()
        ))
    );
    assert!(!printed.contains("hunter2"), "{printed}");

    let mut queue = PromptQueue::default();
    queue.ask_account(
        AccountRequest {
            target: target(),
            tab: None,
            needs_password: true,
            card_sign_in: false,
            gateway: None,
            passwords: VaultPasswords::default(),
        },
        String::new(),
        MonitorPicker::new(Vec::new(), &RdpMonitorChoice::default()),
        None,
    );
    queue.update(Message::Username("alice".into()));
    queue.update(Message::Entry(
        crate::session::prompt::EntryMessage::Password("hunter2".into()),
    ));
    let Some(Pending::Account {
        entry: Some(entry), ..
    }) = queue.items.front()
    else {
        panic!("the account dialog asks for the password");
    };
    assert!(entry.is_valid(), "the typed password is held by the entry");
}

/// Smart card sign-in asks for no password and needs no user name.
#[test]
fn smart_card_sign_in_connects_without_a_password_or_user_name() {
    let mut queue = PromptQueue::default();
    queue.ask_account(
        AccountRequest {
            target: target(),
            tab: None,
            needs_password: false,
            card_sign_in: true,
            gateway: None,
            passwords: VaultPasswords::default(),
        },
        String::new(),
        MonitorPicker::new(Vec::new(), &RdpMonitorChoice::default()),
        None,
    );
    queue.update(Message::Entry(
        crate::session::prompt::EntryMessage::Password("typed anyway".into()),
    ));
    let Outcome::Connect {
        request,
        username,
        password,
        ..
    } = queue.update(Message::Submit)
    else {
        panic!("smart card sign-in connects without a user name");
    };
    assert!(request.card_sign_in);
    assert!(username.is_empty());
    assert!(password.is_none(), "no password is handed over");
}

#[test]
fn the_account_dialog_hands_over_the_chosen_monitors() {
    let monitor = |name: &str, x: i32| transitus_display::Monitor {
        name: name.into(),
        x,
        y: 0,
        width: 1920,
        height: 1080,
        scale: 1.25,
        primary: x == 0,
    };
    let mut queue = PromptQueue::default();
    queue.ask_account(
        AccountRequest {
            target: target(),
            tab: None,
            needs_password: false,
            card_sign_in: false,
            gateway: None,
            passwords: VaultPasswords::default(),
        },
        "alice".into(),
        MonitorPicker::new(
            vec![monitor("A", 0), monitor("B", 1920)],
            &RdpMonitorChoice::default(),
        ),
        None,
    );
    queue.update(Message::Monitors(monitor_picker::Message::OnMonitors(true)));
    for name in ["A", "B"] {
        queue.update(Message::Monitors(monitor_picker::Message::Select(
            name.to_owned(),
            false,
        )));
    }
    assert!(
        matches!(queue.update(Message::Submit), Outcome::None),
        "no monitor selected"
    );
    queue.update(Message::Monitors(monitor_picker::Message::Select(
        "B".to_owned(),
        true,
    )));

    let Outcome::Connect { monitors, .. } = queue.update(Message::Submit) else {
        panic!("connects");
    };
    let setup = monitors.setup().expect("monitors");
    assert_eq!(setup.layout.len(), 1);
    assert_eq!(setup.layout.primary().name, "B");
    assert_eq!(setup.placement_scale, 1.25);
    assert_ne!(monitors.choice(), RdpMonitorChoice::default());
}

#[test]
fn an_unknown_certificate_is_answered_only_by_the_user() {
    let mut queue = PromptQueue::default();
    let (ask, mut rx) = ask(TrustProblem::Unknown {
        reason: "self-signed".into(),
    });
    queue.ask_trust(ask);
    queue.update(Message::Submit);
    assert!(rx.try_recv().is_err(), "enter does not accept");

    queue.update(Message::Trust(TrustDecision::AcceptOnce));

    assert_eq!(rx.try_recv(), Ok(TrustDecision::AcceptOnce));
    assert!(queue.is_empty());
}

#[test]
fn the_changed_certificate_prompt_shows_both_fingerprints_and_maps_its_buttons() {
    let previous = Fingerprint::of(b"old");
    let changed = certificate(TrustProblem::Changed { pinned: previous });
    let Presented::Changed(shown) = question(&changed, None, false).presented else {
        panic!("a changed certificate gets the changed prompt");
    };
    assert_eq!(shown.previous, previous.colon_hex());
    assert_eq!(shown.current, changed.info.fingerprint.colon_hex());
    assert_ne!(shown.previous, shown.current);
    assert!(shown.title.contains("win:3389") && shown.title.contains("changed"));
    assert_eq!(shown.details.len(), 3, "subject, issuer, expiry");
    assert!(
        shown.details.iter().all(|line| !line.contains('\x1b')),
        "server text is cleaned"
    );

    // Close first (the primary) answers Reject; only Update answers AcceptAndStore;
    // there is no trust-once.
    assert_eq!(
        question(&changed, None, false).choices(),
        [
            (strings::IDENTITY_CHANGED_CLOSE, TrustDecision::Reject),
            (
                strings::IDENTITY_CHANGED_UPDATE,
                TrustDecision::AcceptAndStore
            ),
        ]
    );

    // An unknown certificate has no previous fingerprint and keeps its own prompt.
    let unknown = certificate(TrustProblem::Unknown {
        reason: "self\x1b[0m-signed".into(),
    });
    let Presented::Unknown(shown) = question(&unknown, None, false).presented else {
        panic!("an unknown certificate gets the unknown prompt");
    };
    assert_eq!(shown.title, strings::RDP_CERT_UNKNOWN_TITLE);
    assert!(shown.lines.iter().all(|line| !line.contains('\x1b')));
    assert!(shown.lines[0].contains("win:3389"));
    assert_eq!(
        question(&unknown, None, false).choices(),
        [
            (strings::RDP_CERT_REJECT, TrustDecision::Reject),
            (strings::RDP_CERT_ACCEPT_ONCE, TrustDecision::AcceptOnce),
            (strings::RDP_CERT_REMEMBER, TrustDecision::AcceptAndStore),
        ]
    );
}

#[test]
fn the_certificate_question_names_an_inherited_credential_and_only_then() {
    let note = "This connection will sign in with a stored credential inherited from Lab";
    let unknown = certificate(TrustProblem::Unknown {
        reason: "self-signed".into(),
    });
    let changed = certificate(TrustProblem::Changed {
        pinned: Fingerprint::of(b"old"),
    });
    for certificate in [&unknown, &changed] {
        let lines = |sign_in| match question(certificate, sign_in, false).presented {
            Presented::Unknown(shown) => shown.lines,
            Presented::Changed(shown) => shown.details,
        };
        assert!(!lines(None).iter().any(|line| line.contains("inherited")));
        assert_eq!(lines(Some(note)).last().map(String::as_str), Some(note));
    }
}

#[test]
fn the_policy_leaves_the_changed_certificate_prompt_with_close_and_the_policy_message() {
    let changed = certificate(TrustProblem::Changed {
        pinned: Fingerprint::of(b"old"),
    });
    let forbidden = question(&changed, None, true);
    assert!(forbidden.forbid_update);
    assert_eq!(
        forbidden.choices(),
        [(strings::IDENTITY_CHANGED_CLOSE, TrustDecision::Reject)],
        "no update option"
    );
    // The unknown certificate prompt is unaffected.
    let unknown = certificate(TrustProblem::Unknown { reason: "x".into() });
    assert_eq!(question(&unknown, None, true).choices().len(), 3);
}

#[test]
fn under_the_policy_a_stray_update_answer_for_a_changed_certificate_is_a_rejection() {
    let mut queue = PromptQueue::default();
    queue.set_forbid_changed_update(true);
    let (changed, mut rx) = ask(TrustProblem::Changed {
        pinned: Fingerprint::of(b"old"),
    });
    queue.ask_trust(changed);
    queue.update(Message::Trust(TrustDecision::AcceptAndStore));
    assert_eq!(rx.try_recv(), Ok(TrustDecision::Reject));

    // An unknown certificate can still be remembered.
    let (unknown, mut rx) = ask(TrustProblem::Unknown { reason: "x".into() });
    queue.ask_trust(unknown);
    queue.update(Message::Trust(TrustDecision::AcceptAndStore));
    assert_eq!(rx.try_recv(), Ok(TrustDecision::AcceptAndStore));
}

#[test]
fn a_changed_certificate_is_answered_by_close_or_update_and_never_by_accept_once() {
    for (decision, expected) in [
        (TrustDecision::Reject, TrustDecision::Reject),
        (TrustDecision::AcceptAndStore, TrustDecision::AcceptAndStore),
        (TrustDecision::AcceptOnce, TrustDecision::Reject),
    ] {
        let mut queue = PromptQueue::default();
        let (ask, mut rx) = ask(TrustProblem::Changed {
            pinned: Fingerprint::of(b"old"),
        });
        queue.ask_trust(ask);
        queue.update(Message::Submit);
        assert!(rx.try_recv().is_err(), "enter does not answer");

        queue.update(Message::Trust(decision));

        assert_eq!(rx.try_recv(), Ok(expected), "{decision:?}");
        assert!(queue.is_empty());
    }
}

#[test]
fn cancelling_rejects_and_a_closed_session_withdraws_its_question() {
    let mut queue = PromptQueue::default();
    let (first, mut rx) = ask(TrustProblem::Unknown { reason: "x".into() });
    queue.ask_trust(first);
    queue.update(Message::Cancel);
    assert_eq!(rx.try_recv(), Ok(TrustDecision::Reject));

    let (second, rx) = ask(TrustProblem::Unknown { reason: "x".into() });
    queue.ask_trust(second);
    drop(rx);
    queue.prune();
    assert!(queue.is_empty());
}

use iced::keyboard::key::Named;

use crate::dialogs::keys::harness::{Ui, press, release};

/// The messages as the names they debug-print to.
fn names(messages: &[Message]) -> Vec<String> {
    messages.iter().map(|m| format!("{m:?}")).collect()
}

fn focus_id() -> String {
    Ui::<Message>::named(INPUT_ID)
}

fn escape() -> iced::Event {
    press(Named::Escape, false)
}

/// A queue with one certificate question and the receiver of its answer.
fn trust_queue(
    problem: TrustProblem,
    forbid_update: bool,
) -> (PromptQueue, oneshot::Receiver<TrustDecision>) {
    let mut queue = PromptQueue::default();
    queue.set_forbid_changed_update(forbid_update);
    let (ask, rx) = ask(problem);
    queue.ask_trust(ask);
    (queue, rx)
}

fn unknown() -> TrustProblem {
    TrustProblem::Unknown { reason: "x".into() }
}

fn changed() -> TrustProblem {
    TrustProblem::Changed {
        pinned: Fingerprint::of(b"old"),
    }
}

#[test]
fn an_unknown_certificate_is_rejected_by_enter_on_the_focused_reject_and_by_escape() {
    for (focused, keys) in [
        (true, "enter"),
        (true, "space"),
        (true, "escape"),
        (false, "escape"),
    ] {
        let (mut queue, mut rx) = trust_queue(unknown(), false);
        let sent = {
            let mut ui = Ui::new(queue.view().expect("dialog"));
            if focused {
                ui.focus(INPUT_ID);
                assert_eq!(ui.focused(), Some(focus_id()));
            }
            match keys {
                "enter" => ui.tap(Named::Enter),
                "space" => ui.tap(Named::Space),
                _ => ui.send(&[escape()], None),
            }
        };
        assert_eq!(names(&sent), ["Trust(Reject)"], "{keys}, focused {focused}");
        for message in sent {
            queue.update(message);
        }
        assert_eq!(rx.try_recv(), Ok(TrustDecision::Reject));
    }
}

#[test]
fn a_changed_certificate_starts_on_close_and_updating_is_only_a_deliberate_press() {
    let (queue, _rx) = trust_queue(changed(), false);
    let mut ui = Ui::new(queue.view().expect("dialog"));
    ui.focus(INPUT_ID);
    assert_eq!(ui.focused(), Some(focus_id()));
    assert_eq!(ui.focused_position(), Some(0), "Close comes first");
    assert_eq!(names(&ui.tap(Named::Enter)), ["Trust(Reject)"]);
    ui.tab();
    assert_eq!(names(&ui.tap(Named::Enter)), ["Trust(AcceptAndStore)"]);

    // Under the policy there is nothing to move to.
    let (queue, _rx) = trust_queue(changed(), true);
    let mut ui = Ui::new(queue.view().expect("dialog"));
    assert_eq!(ui.focusables().len(), 1, "Close only");
    ui.focus(INPUT_ID);
    assert_eq!(names(&ui.tap(Named::Enter)), ["Trust(Reject)"]);
}

#[test]
fn an_enter_held_down_from_the_previous_dialog_cannot_answer_a_certificate() {
    let (mut queue, mut rx) = trust_queue(unknown(), false);
    let mut ui = Ui::new(queue.view().expect("dialog"));
    ui.focus(INPUT_ID);
    let mut events: Vec<iced::Event> = (0..20).map(|_| press(Named::Enter, true)).collect();
    events.push(release(Named::Enter));
    assert!(ui.send(&events, None).is_empty());
    drop(ui);
    assert!(rx.try_recv().is_err(), "the question is still open");
    assert!(!queue.is_empty());
    queue.update(Message::Cancel);
}

fn account_queue(needs_password: bool) -> PromptQueue {
    let mut queue = PromptQueue::default();
    queue.ask_account(
        AccountRequest {
            target: target(),
            tab: None,
            needs_password,
            card_sign_in: false,
            gateway: None,
            passwords: VaultPasswords::default(),
        },
        "alice".into(),
        MonitorPicker::new(Vec::new(), &RdpMonitorChoice::default()),
        None,
    );
    queue
}

#[test]
fn the_account_dialog_reaches_the_password_with_tab_and_connects_with_enter() {
    let queue = account_queue(true);
    let mut ui = Ui::new(queue.view().expect("dialog"));
    ui.focus(INPUT_ID);
    assert_eq!(ui.focused(), Some(focus_id()), "the user name has focus");
    assert_eq!(names(&ui.tap(Named::Enter)), ["Submit"]);
    ui.tab();
    assert_eq!(ui.focused_position(), Some(1), "the password field");
    assert_eq!(names(&ui.tap(Named::Enter)), ["Submit"]);
    ui.tab();
    assert_eq!(names(&ui.tap(Named::Enter)), ["Cancel"]);
    ui.tab();
    assert_eq!(names(&ui.tap(Named::Enter)), ["Submit"], "Connect");
    assert_eq!(names(&ui.send(&[escape()], None)), ["Cancel"]);
}

#[test]
fn enter_connects_from_the_account_dialog_when_nothing_has_focus() {
    let mut queue = account_queue(false);
    let sent = Ui::new(queue.view().expect("dialog")).tap(Named::Enter);
    assert_eq!(names(&sent), ["Submit"]);
    let Outcome::Connect { username, .. } = queue.update(sent.into_iter().next().expect("one"))
    else {
        panic!("a complete account connects");
    };
    assert_eq!(username, "alice");
}

#[test]
fn a_notice_is_dismissed_with_enter_or_escape_and_focuses_ok() {
    let mut queue = PromptQueue::default();
    queue.notice("no".into());
    let mut ui = Ui::new(queue.view().expect("dialog"));
    ui.focus(INPUT_ID);
    assert_eq!(ui.focused(), Some(focus_id()));
    assert_eq!(names(&ui.tap(Named::Enter)), ["Dismiss"]);
    assert_eq!(names(&ui.send(&[escape()], None)), ["Dismiss"]);
}

fn account_queue_for(tab: Option<TabId>) -> PromptQueue {
    let mut queue = PromptQueue::default();
    queue.ask_account(
        AccountRequest {
            target: target(),
            tab,
            needs_password: true,
            card_sign_in: false,
            gateway: None,
            passwords: VaultPasswords::default(),
        },
        String::new(),
        MonitorPicker::new(Vec::new(), &RdpMonitorChoice::default()),
        None,
    );
    queue
}

#[test]
fn cancelling_the_account_dialog_of_an_existing_tab_hands_the_request_back() {
    for message in [Message::Cancel, Message::Dismiss] {
        let mut queue = account_queue_for(Some(TabId::test(7)));
        let Outcome::Cancelled { request } = queue.update(message) else {
            panic!("a cancelled account dialog of a tab is reported");
        };
        assert_eq!(request.tab, Some(TabId::test(7)));
        assert!(queue.is_empty());
    }
}

#[test]
fn cancelling_an_account_dialog_without_a_tab_reports_nothing() {
    let mut queue = account_queue_for(None);
    assert!(matches!(queue.update(Message::Cancel), Outcome::None));
    assert!(queue.is_empty());
}

#[test]
fn answering_a_dialog_with_another_waiting_asks_for_focus_on_the_next() {
    let mut queue = PromptQueue::default();
    let (first, _rx1) = ask(unknown());
    let (second, _rx2) = ask(unknown());
    queue.ask_trust(first);
    queue.ask_trust(second);

    assert!(matches!(queue.update(Message::Cancel), Outcome::Focus));
    assert!(
        matches!(queue.update(Message::Cancel), Outcome::None),
        "nothing is left to focus"
    );
    assert!(matches!(queue.update(Message::Cancel), Outcome::None));
}

#[test]
fn a_new_kind_of_dialog_does_not_inherit_focus_from_the_one_before() {
    let (mut queue, _rx) = trust_queue(unknown(), false);
    queue.notice("next".into());
    let mut ui = Ui::new(queue.view().expect("dialog"));
    ui.focus(INPUT_ID);
    let cache = ui.into_cache();
    queue.update(Message::Cancel);
    let mut ui = Ui::rebuild(queue.view().expect("notice"), cache);
    assert_eq!(ui.focused(), None, "until the app focuses the new dialog");
    assert!(ui.tap(Named::Space).is_empty());
}

/// An account dialog with the Saved choice open.
fn saved_queue(saved: SavedCredentials) -> PromptQueue {
    let mut queue = PromptQueue::default();
    queue.ask_account(
        AccountRequest {
            target: target(),
            tab: None,
            needs_password: true,
            card_sign_in: false,
            gateway: None,
            passwords: VaultPasswords::default(),
        },
        "alice".into(),
        MonitorPicker::new(Vec::new(), &RdpMonitorChoice::default()),
        Some(saved),
    );
    queue.update(Message::Entry(EntryMessage::Method(EntryMethod::Saved)));
    queue
}

#[test]
fn a_locked_sign_in_prompt_offers_unlock() {
    let queue = saved_queue(SavedCredentials::Locked);
    let mut ui = Ui::new(queue.view().expect("dialog"));
    ui.tab();
    ui.tab();
    assert_eq!(names(&ui.tap(Named::Enter)), ["Unlock"]);
}

#[test]
fn unlocking_fills_the_saved_list_and_keeps_typed_text() {
    let mut queue = saved_queue(SavedCredentials::Locked);
    queue.update(Message::Entry(EntryMessage::Password("hunter2".into())));
    queue.refresh_saved(&SavedCredentials::Available(vec![
        crate::session_lock::CredentialName::new(CredentialRef::random(), None),
    ]));

    let mut ui = Ui::new(queue.view().expect("dialog"));
    ui.focus(INPUT_ID);
    assert_eq!(ui.focused(), Some(focus_id()), "the list to choose from");
    drop(ui);

    queue.update(Message::Entry(EntryMessage::Method(EntryMethod::Password)));
    let Outcome::Connect {
        username, password, ..
    } = queue.update(Message::Submit)
    else {
        panic!("a complete account connects");
    };
    assert_eq!(username, "alice");
    assert_eq!(password.expect("typed").expose_secret(), "hunter2");
}
