use transitus_ssh::auth::AuthMethodKind;
use transitus_ssh::profile::AlgorithmProfile;

use super::*;

#[test]
fn a_policy_notice_is_shown_once_and_a_reconnect_removes_only_it() {
    let mut status = SessionStatus::new(Protocol::Ssh, "h");
    status.warn(Warning::Ssh(SshWarning::AgentForwardingEnabled));
    status.warn(Warning::PolicyTightened(Tightened::SshAgentForwarding));
    status.warn(Warning::PolicyTightened(Tightened::SshAgentForwarding));
    status.warn(Warning::PolicyTightened(Tightened::SshX11Forwarding));
    assert_eq!(status.warnings().len(), 3);

    status.clear_policy_tightened();

    assert_eq!(
        status.warnings(),
        [Warning::Ssh(SshWarning::AgentForwardingEnabled)]
    );
}

#[test]
fn the_policy_notice_names_the_feature_and_asks_for_a_reconnect() {
    let text = Warning::PolicyTightened(Tightened::SshAgentForwarding).text();

    assert!(text.contains("SSH agent forwarding"), "{text}");
    assert!(
        text.ends_with("this tab still has it. Reconnect to apply"),
        "{text}"
    );
}

fn negotiated(strict_kex: bool, host_key: &str) -> NegotiatedAlgorithms {
    NegotiatedAlgorithms {
        kex: "curve25519-sha256".into(),
        host_key: host_key.into(),
        client_cipher: "chacha20-poly1305@openssh.com".into(),
        server_cipher: "chacha20-poly1305@openssh.com".into(),
        client_mac: "none".into(),
        server_mac: "none".into(),
        strict_kex,
        host_key_fingerprint: None,
    }
}

#[test]
fn legacy_and_terrapin_warnings_show_together_and_neither_replaces_the_other() {
    let mut status = SessionStatus::new(Protocol::Ssh, "alice@router:22");

    status.on_ssh_event(&SshEvent::Warning(SshWarning::StrictKexNotNegotiated));
    status.on_ssh_event(&SshEvent::Negotiated(negotiated(false, "ssh-rsa")));
    status.on_ssh_event(&SshEvent::Warning(SshWarning::AgentForwardingEnabled));

    let warnings = status.warnings();
    assert!(
        warnings.iter().any(
            |w| matches!(w, Warning::LegacyNegotiated { names } if names.contains(&"ssh-rsa"))
        )
    );
    assert!(warnings.contains(&Warning::Ssh(SshWarning::StrictKexNotNegotiated)));
    assert!(warnings.contains(&Warning::Ssh(SshWarning::AgentForwardingEnabled)));
    assert_eq!(
        warnings
            .iter()
            .filter(|w| **w == Warning::Ssh(SshWarning::StrictKexNotNegotiated))
            .count(),
        1,
        "the event and the negotiation report the same condition once"
    );
    for warning in warnings {
        assert!(!warning.text().is_empty());
    }
}

#[test]
fn a_legacy_allowing_profile_shows_no_legacy_warning_until_legacy_is_negotiated() {
    let profile = AlgorithmProfile::legacy_network_gear();
    assert!(profile.legacy_report().needs_warning());
    let mut status = SessionStatus::new(Protocol::Ssh, "alice@router:22");

    assert!(status.warnings().is_empty());
    status.on_ssh_event(&SshEvent::Negotiated(negotiated(true, "ssh-ed25519")));

    assert!(status.warnings().is_empty(), "{:?}", status.warnings());
}

#[test]
fn a_rekey_onto_modern_algorithms_clears_the_legacy_warning() {
    let mut status = SessionStatus::new(Protocol::Ssh, "alice@router:22");
    status.on_ssh_event(&SshEvent::Negotiated(negotiated(true, "ssh-rsa")));
    assert!(
        status
            .warnings()
            .iter()
            .any(|w| matches!(w, Warning::LegacyNegotiated { .. }))
    );

    status.on_ssh_event(&SshEvent::Negotiated(negotiated(true, "ssh-ed25519")));

    assert!(status.warnings().is_empty(), "{:?}", status.warnings());
}

#[test]
fn warnings_survive_a_reconnect_and_a_clean_negotiation() {
    let mut status = SessionStatus::new(Protocol::Ssh, "h");
    status.on_ssh_event(&SshEvent::Negotiated(negotiated(false, "ssh-ed25519")));

    status.on_ssh_event(&SshEvent::Negotiated(negotiated(true, "ssh-ed25519")));

    assert!(
        status
            .warnings()
            .contains(&Warning::Ssh(SshWarning::StrictKexNotNegotiated)),
        "once exposed, the indicator stays for the tab's life"
    );
    assert_eq!(status.negotiated().map(|n| n.strict_kex), Some(true));
}

#[test]
fn host_key_store_warnings_are_listed_once_each_across_reconnects() {
    let mut status = SessionStatus::new(Protocol::Ssh, "alice@h:22");
    let not_stored = SshWarning::HostKeyNotStored("store is read-only".into());
    let unreadable = SshWarning::KnownHostsUnreadable("`known_hosts`: denied".into());

    for _ in 0..2 {
        status.on_ssh_event(&SshEvent::Warning(not_stored.clone()));
        status.on_ssh_event(&SshEvent::Warning(unreadable.clone()));
    }

    assert_eq!(
        status.warnings(),
        [Warning::Ssh(not_stored), Warning::Ssh(unreadable)]
    );
    for warning in status.warnings() {
        assert!(!warning.text().is_empty());
    }
}

#[test]
fn telnet_is_always_marked_unencrypted() {
    let status = SessionStatus::new(Protocol::Telnet, "switch:23");
    assert!(matches!(
        status.warnings(),
        [Warning::Unencrypted { message }] if *message == transitus_telnet::UNENCRYPTED_WARNING.message
    ));
    for state in [
        ConnectionState::Connecting,
        ConnectionState::Connected,
        ConnectionState::Disconnected(super::super::connect::DisconnectReason::Closed),
    ] {
        assert!(!status.summary(&state).is_empty());
    }
}

#[test]
fn only_a_disconnected_summary_offers_enter_to_reconnect() {
    let status = SessionStatus::new(Protocol::Ssh, "alice@h:22");
    let down = ConnectionState::Disconnected(super::super::connect::DisconnectReason::Closed);
    assert!(
        status
            .summary(&down)
            .contains(strings::SESSION_ENTER_RECONNECT)
    );
    for state in [
        ConnectionState::Connecting,
        ConnectionState::Connected,
        ConnectionState::Reconnecting,
    ] {
        assert!(
            !status
                .summary(&state)
                .contains(strings::SESSION_ENTER_RECONNECT)
        );
    }
}

#[test]
fn the_summary_names_algorithms_and_the_auth_method() {
    let mut status = SessionStatus::new(Protocol::Ssh, "alice@h:22");
    status.on_ssh_event(&SshEvent::Negotiated(negotiated(true, "ssh-ed25519")));
    status.on_ssh_event(&SshEvent::AuthSucceeded {
        method: AuthMethodKind::PublicKey,
        label: "agent: ed25519".into(),
    });

    let summary = status.summary(&ConnectionState::Connected);

    for needle in [
        "curve25519-sha256",
        "chacha20",
        "ssh-ed25519",
        "agent: ed25519",
    ] {
        assert!(summary.contains(needle), "{summary}");
    }
    assert!(status.warnings().is_empty());
}

#[test]
fn remote_text_loses_control_characters_and_is_capped() {
    assert_eq!(
        clean_remote_text("Welcome\x1b[31m\r\n  to\tthe\x07 box", 100),
        "Welcome [31m to the box"
    );
    let long = clean_remote_text(&"x".repeat(500), 10);
    assert_eq!(long.chars().count(), 11);
}

#[test]
fn remote_text_loses_the_bidirectional_controls_file_names_lose() {
    assert_eq!(
        clean_remote_text("Login to \u{202e}cod.exe\u{202c} \u{2066}x\u{2069}", 100),
        "Login to cod.exe x"
    );
    for c in ('\u{2000}'..='\u{206f}').filter(|&c| is_bidi_control(c)) {
        assert_eq!(clean_remote_text(&format!("a{c}b"), 10), "ab", "{c:?}");
    }
}

/// Every state's actions are what `offered_actions` lists for the shortcuts and the tab menu,
/// and the bar draws no button for any of them; a disconnected bar only hints at Enter.
#[test]
fn the_bar_offers_actions_to_the_shortcuts_but_draws_no_button() {
    use crate::credential_origin::probe::texts;

    let status = SessionStatus::new(Protocol::Ssh, "alice@h:22");
    let cases = [
        (
            ConnectionState::Connected,
            SftpButton::Open,
            vec![BarAction::Sftp, BarAction::Disconnect],
        ),
        (
            ConnectionState::Connected,
            SftpButton::Close,
            vec![BarAction::Sftp, BarAction::Disconnect],
        ),
        (
            ConnectionState::Connecting,
            SftpButton::Hidden,
            vec![BarAction::Disconnect],
        ),
        (
            ConnectionState::Reconnecting,
            SftpButton::Hidden,
            vec![BarAction::Disconnect],
        ),
        (
            ConnectionState::Disconnected(
                super::super::connect::DisconnectReason::ConnectionLost { detail: None },
            ),
            SftpButton::Hidden,
            vec![BarAction::Reconnect],
        ),
    ];
    for (state, sftp, expected) in cases {
        assert_eq!(
            offered_actions(&state, sftp),
            expected,
            "{state:?} {sftp:?}"
        );
        let shown = texts(view::<()>(&status, &state));
        assert!(
            !shown.iter().any(|text| text == "Reconnect"),
            "{state:?} {shown:?}"
        );
        assert_eq!(
            shown
                .iter()
                .any(|text| text.contains(strings::SESSION_ENTER_RECONNECT)),
            state.is_disconnected(),
            "{state:?} {shown:?}"
        );
    }
}

#[test]
fn running_forwards_are_listed_one_per_line_in_the_summary_tip() {
    let mut status = SessionStatus::new(Protocol::Ssh, "alice@h:22");
    status.set_forwards(vec![
        ForwardKind::local(8080, "db", 5432),
        ForwardKind::remote(9000, "::1", 80),
        ForwardKind::dynamic(1080),
    ]);
    let state = ConnectionState::Connected;

    let details = SessionDetails::of(&status, &state);

    assert_eq!(
        details.summary_tip(),
        [
            status.summary(&state),
            "L 127.0.0.1:8080 -> db:5432".to_owned(),
            "R localhost:9000 on the server -> [::1]:80".to_owned(),
            "D 127.0.0.1:1080".to_owned(),
        ]
    );
}

/// The popup body: every warning, forward and the banner in full under their headings, and
/// no heading for a section with nothing in it.
#[test]
fn the_details_view_lists_the_sections_in_full_and_omits_the_empty_ones() {
    let mut status = crowded_status();
    status.on_ssh_event(&SshEvent::Banner("Welcome to the box".into()));
    let state = ConnectionState::Connected;
    let details = SessionDetails::of(&status, &state);

    let shown: Vec<(&str, String, bool)> = details
        .texts()
        .into_iter()
        .map(|part| (part.heading, part.text, part.danger))
        .collect();

    let lines = |heading| details.lines_of(heading).expect("section").join("\n");
    let expected = [
        (
            strings::SESSION_DETAILS_SUMMARY,
            status.summary(&state),
            false,
        ),
        (
            strings::SESSION_DETAILS_CONNECTION,
            lines(strings::SESSION_DETAILS_CONNECTION),
            false,
        ),
        (
            strings::SESSION_DETAILS_SECURITY,
            lines(strings::SESSION_DETAILS_SECURITY),
            false,
        ),
        (
            strings::SESSION_DETAILS_WARNINGS,
            status
                .warnings()
                .iter()
                .map(Warning::text)
                .collect::<Vec<_>>()
                .join("\n"),
            true,
        ),
        (
            strings::SESSION_DETAILS_FORWARDS,
            status
                .forwards()
                .iter()
                .map(strings::session_forward_detail)
                .collect::<Vec<_>>()
                .join("\n"),
            false,
        ),
        (
            strings::SESSION_DETAILS_BANNER,
            "Welcome to the box".to_owned(),
            false,
        ),
    ];
    assert_eq!(shown, expected);

    let plain = SessionDetails::of(&SessionStatus::new(Protocol::Ssh, "h:22"), &state);
    let headings: Vec<_> = plain.texts().iter().map(|part| part.heading).collect();
    assert_eq!(
        headings,
        [
            strings::SESSION_DETAILS_SUMMARY,
            strings::SESSION_DETAILS_CONNECTION
        ]
    );
}

fn row(label: &str, value: &str) -> String {
    strings::session_detail_row(label, value)
}

fn algorithms(fingerprint: Option<&str>) -> NegotiatedAlgorithms {
    NegotiatedAlgorithms {
        kex: "curve25519-sha256".into(),
        host_key: "ssh-ed25519".into(),
        client_cipher: "chacha20-poly1305@openssh.com".into(),
        server_cipher: "aes256-gcm@openssh.com".into(),
        client_mac: "hmac-sha2-256".into(),
        server_mac: "hmac-sha2-512".into(),
        strict_kex: true,
        host_key_fingerprint: fingerprint.map(str::to_owned),
    }
}

#[test]
fn an_ssh_session_lists_its_negotiation_host_key_fingerprint_and_auth() {
    let mut status = SessionStatus::new(Protocol::Ssh, "alice@h:22");
    status.set_route(Some("jump -> h".into()));
    status.on_ssh_event(&SshEvent::Negotiated(algorithms(Some("SHA256:abc"))));
    status.on_ssh_event(&SshEvent::AuthSucceeded {
        label: "public key".into(),
        method: AuthMethodKind::PublicKey,
    });
    status.on_ssh_event(&SshEvent::ExitStatus(3));

    let details = SessionDetails::of(&status, &ConnectionState::Connected);

    assert_eq!(
        details.lines_of(strings::SESSION_DETAILS_CONNECTION),
        Some(
            [
                row(strings::SESSION_DETAIL_PROTOCOL, "SSH"),
                row(strings::SESSION_DETAIL_ENDPOINT, "alice@h:22"),
                row(strings::SESSION_DETAIL_ROUTE, "jump -> h"),
                row(strings::SESSION_DETAIL_STATE, "Connected"),
            ]
            .as_slice()
        )
    );
    assert_eq!(
        details.lines_of(strings::SESSION_DETAILS_SECURITY),
        Some(
            [
                row(strings::SESSION_DETAIL_KEX, "curve25519-sha256"),
                row(strings::SESSION_DETAIL_HOST_KEY_ALGORITHM, "ssh-ed25519"),
                row(strings::SESSION_DETAIL_HOST_KEY_FINGERPRINT, "SHA256:abc"),
                row(
                    strings::SESSION_DETAIL_CIPHER,
                    "chacha20-poly1305@openssh.com (client), aes256-gcm@openssh.com (server)"
                ),
                row(
                    strings::SESSION_DETAIL_MACS,
                    "hmac-sha2-256 (client), hmac-sha2-512 (server)"
                ),
                row(strings::SESSION_DETAIL_STRICT_KEX, "Yes"),
                row(strings::SESSION_DETAIL_AUTH, "public key"),
            ]
            .as_slice()
        )
    );
    assert_eq!(
        details.lines_of(strings::SESSION_DETAILS_SESSION),
        Some([row(strings::SESSION_DETAIL_EXIT_STATUS, "3")].as_slice())
    );
}

#[test]
fn an_ssh_session_without_a_host_key_fingerprint_or_negotiation_has_no_such_rows() {
    let mut status = SessionStatus::new(Protocol::Ssh, "h:22");
    let before = SessionDetails::of(&status, &ConnectionState::Connecting);
    assert_eq!(before.lines_of(strings::SESSION_DETAILS_SECURITY), None);
    assert_eq!(before.lines_of(strings::SESSION_DETAILS_SESSION), None);

    status.on_ssh_event(&SshEvent::Negotiated(algorithms(None)));
    let details = SessionDetails::of(&status, &ConnectionState::Connected);
    let security = details
        .lines_of(strings::SESSION_DETAILS_SECURITY)
        .expect("security");
    assert!(
        !security
            .iter()
            .any(|line| line.starts_with(strings::SESSION_DETAIL_HOST_KEY_FINGERPRINT))
    );
    assert!(
        security
            .iter()
            .any(|line| line.starts_with(strings::SESSION_DETAIL_KEX))
    );
}

#[test]
fn a_telnet_session_says_it_is_unencrypted_and_who_echoes() {
    let mut status = SessionStatus::new(Protocol::Telnet, "switch:23");
    status.set_remote_echo(true);

    let details = SessionDetails::of(&status, &ConnectionState::Connected);

    assert_eq!(
        details.lines_of(strings::SESSION_DETAILS_SECURITY),
        Some(
            [
                row(
                    strings::SESSION_DETAIL_ENCRYPTION,
                    strings::SESSION_DETAIL_UNENCRYPTED
                ),
                row(strings::SESSION_DETAIL_REMOTE_ECHO, "Server echo on"),
            ]
            .as_slice()
        )
    );
}

#[test]
fn serial_and_local_shell_sessions_have_only_their_connection_rows() {
    for (protocol, endpoint, label) in [
        (Protocol::Serial, "COM3", "Serial"),
        (Protocol::LocalShell, "pwsh", "Local shell"),
    ] {
        let status = SessionStatus::new(protocol, endpoint);
        let details = SessionDetails::of(&status, &ConnectionState::Connected);
        assert_eq!(
            details.lines_of(strings::SESSION_DETAILS_CONNECTION),
            Some(
                [
                    row(strings::SESSION_DETAIL_PROTOCOL, label),
                    row(strings::SESSION_DETAIL_ENDPOINT, endpoint),
                    row(strings::SESSION_DETAIL_STATE, "Connected"),
                ]
                .as_slice()
            )
        );
        assert_eq!(details.lines_of(strings::SESSION_DETAILS_SECURITY), None);
        assert_eq!(details.lines_of(strings::SESSION_DETAILS_SESSION), None);
    }
}

/// Warnings, forwards and the banner are all kept in full, none cut to fit the line.
#[test]
fn the_details_hold_every_warning_forward_and_the_banner_in_full() {
    let mut status = crowded_status();
    status.on_ssh_event(&SshEvent::Banner("Welcome\nto the box".into()));

    let details = SessionDetails::of(&status, &ConnectionState::Connected);

    assert_eq!(details.warnings.len(), 3);
    for (shown, warning) in details.warnings.iter().zip(status.warnings()) {
        assert_eq!(*shown, warning.text());
    }
    assert_eq!(details.forwards.len(), 2);
    assert_eq!(details.banner.as_deref(), Some("Welcome to the box"));
    let tip = details.summary_tip();
    assert_eq!(tip.len(), 1 + 2 + 1);
    assert_eq!(
        tip.last().map(String::as_str),
        Some("Server banner: Welcome to the box")
    );
}

fn crowded_status() -> SessionStatus {
    let mut status = SessionStatus::new(Protocol::Telnet, "switch:23");
    status.warn(Warning::Unencrypted { message: "second" });
    status.warn(Warning::Unencrypted { message: "third" });
    status.set_forwards(vec![
        ForwardKind::local(8080, "db", 5432),
        ForwardKind::dynamic(1080),
    ]);
    status
}

/// The height must not depend on what the tab has to say: the bar sits in a fixed 28 px
/// strip and a remote display above it must not resize when the active tab changes.
#[test]
fn the_bar_has_one_height_for_a_plain_a_telnet_and_a_crowded_session() {
    use crate::dialogs::keys::harness::natural_height;

    let state = ConnectionState::Connected;
    let mut crowded = crowded_status();
    crowded.on_ssh_event(&SshEvent::Banner("Welcome".into()));
    let height = |status: &SessionStatus| natural_height(view::<()>(status, &state));

    let plain = height(&SessionStatus::new(Protocol::Ssh, "alice@h:22"));

    assert!(plain > 0.0);
    for status in [SessionStatus::new(Protocol::Telnet, "switch:23"), crowded] {
        assert!((height(&status) - plain).abs() < 0.01);
    }
}

#[test]
fn the_line_carries_no_warning_text_and_the_warnings_stay_listed_in_full() {
    use crate::credential_origin::probe::texts;

    let state = ConnectionState::Connected;
    let crowded = crowded_status();
    let shown = texts(view::<()>(&crowded, &state));
    let all: Vec<String> = crowded.warnings().iter().map(Warning::text).collect();

    assert_eq!(all.len(), 3);
    for warning in &all {
        assert!(!shown.contains(warning), "{warning}: {shown:?}");
    }
    assert!(!shown.iter().any(|text| text.starts_with('+')), "{shown:?}");
    let details = SessionDetails::of(&crowded, &state);
    assert_eq!(details.warning_lines(), all);

    let plain = SessionDetails::of(&SessionStatus::new(Protocol::Telnet, "switch:23"), &state);
    assert_eq!(plain.warning_lines().len(), 1);
}

#[test]
fn the_segment_leaves_the_details_button_to_the_status_bar() {
    use crate::panels::focus_probe::Probe;

    let state = ConnectionState::Connected;
    for status in [
        SessionStatus::new(Protocol::Ssh, "alice@h:22"),
        SessionStatus::new(Protocol::Telnet, "switch:23"),
        crowded_status(),
    ] {
        let mut probe = Probe::new(view::<()>(&status, &state));
        assert_eq!(probe.focusable_count(), 0, "{:?}", status.protocol());
    }
}

#[test]
fn a_stored_forward_is_named_in_its_warning() {
    let spec = transitus_core::model::PortForwardSpec::Local {
        bind_addr: "::1".into(),
        bind_port: 0,
        remote_host: "db".into(),
        remote_port: 5432,
        allow_non_loopback_bind: false,
    };
    let forward = strings::session_forward_spec(&spec);
    assert_eq!(forward, "L [::1]:auto -> db:5432");
    let warning = Warning::Forward {
        forward,
        error: "could not bind".into(),
    };
    assert!(warning.text().contains("L [::1]:auto -> db:5432"));
}

#[test]
fn a_declined_trusted_x11_question_stays_in_the_bar_once_per_connection() {
    let mut status = SessionStatus::new(Protocol::Ssh, "router:22");
    let declined = SshEvent::Warning(SshWarning::X11TrustedNotAllowed);
    status.on_ssh_event(&declined);
    status.on_ssh_event(&declined);
    let [warning] = status.warnings() else {
        panic!("{:?}", status.warnings());
    };
    assert_eq!(*warning, Warning::Ssh(SshWarning::X11TrustedNotAllowed));
    assert!(warning.text().contains("X11 forwarding was not enabled"));
}

fn x11_warnings_after(events: &[SshWarning]) -> Vec<Warning> {
    let mut status = SessionStatus::new(Protocol::Ssh, "router:22");
    for warning in events {
        status.on_ssh_event(&SshEvent::Warning(warning.clone()));
    }
    status.warnings().to_vec()
}

#[test]
fn a_later_allow_replaces_the_declined_x11_notice() {
    let shown = x11_warnings_after(&[
        SshWarning::X11TrustedNotAllowed,
        SshWarning::X11TrustedForwardingEnabled,
    ]);
    assert_eq!(
        shown,
        [Warning::Ssh(SshWarning::X11TrustedForwardingEnabled)]
    );
}

#[test]
fn a_later_decline_replaces_the_allowed_x11_notice() {
    let shown = x11_warnings_after(&[
        SshWarning::X11TrustedForwardingEnabled,
        SshWarning::X11TrustedNotAllowed,
        SshWarning::X11TrustedNotAllowed,
    ]);
    assert_eq!(shown, [Warning::Ssh(SshWarning::X11TrustedNotAllowed)]);
}

#[test]
fn a_new_x11_answer_keeps_every_other_warning() {
    let shown = x11_warnings_after(&[
        SshWarning::X11TrustedNotAllowed,
        SshWarning::StrictKexNotNegotiated,
        SshWarning::X11TrustedForwardingEnabled,
    ]);
    assert_eq!(
        shown,
        [
            Warning::Ssh(SshWarning::StrictKexNotNegotiated),
            Warning::Ssh(SshWarning::X11TrustedForwardingEnabled),
        ]
    );
}

#[test]
fn a_long_summary_and_warning_stay_on_one_line_each_in_a_narrow_bar() {
    let status = SessionStatus::new(Protocol::Telnet, "switch-".repeat(60) + ":23");
    let state = ConnectionState::Connected;
    let height = |width: f32| {
        crate::panels::row_cues::paint::laid_out_height(view::<()>(&status, &state), width)
    };
    let wide = height(6000.0);
    assert!(wide > 0.0);
    assert_eq!(height(300.0), wide);
    assert_eq!(height(120.0), wide);
}

#[test]
fn every_state_builds_a_bar() {
    let status = SessionStatus::new(Protocol::Serial, "COM3");
    for state in [
        ConnectionState::Connecting,
        ConnectionState::Reconnecting,
        ConnectionState::Connected,
        ConnectionState::Disconnected(super::super::connect::DisconnectReason::ClosedByUser),
    ] {
        drop(view::<()>(&status, &state));
    }
}

#[test]
fn every_session_chord_has_its_bar_action() {
    let actions: Vec<_> = Chord::ALL.into_iter().map(BarAction::for_chord).collect();
    assert_eq!(
        actions,
        [
            None,
            None,
            None,
            Some(BarAction::Reconnect),
            Some(BarAction::Disconnect),
            Some(BarAction::Sftp),
            None,
            None,
        ]
    );
}
