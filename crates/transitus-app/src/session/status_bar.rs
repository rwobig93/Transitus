//! The session status bar: protocol, endpoint and route, connection state, for SSH the
//! negotiated algorithms and the auth method, and the session's standing security warnings.
//!
//! # Warnings are persistent
//!
//! Every phase-5 security control has a user-facing half here (unencrypted Telnet, Terrapin /
//! strict KEX, legacy algorithms, agent forwarding, trusted X11, non-loopback forwards, ...).
//! [`SessionStatus`] keeps each warning for the life of the tab: a warning is never replaced
//! by another one, never dismissed and never cleared by a reconnect, and the bar shows all of
//! them together whenever the session's tab is active. Warnings are deduplicated by what they
//! say, so a reconnect that raises the same condition again does not repeat it. Derived
//! warnings (the legacy algorithms actually negotiated) are recomputed from the latest
//! negotiation and keep their own slot.
//!
//! Remote text (banner, reasons) is shown as plain text with control characters removed; it
//! never goes through the terminal emulator.

use iced::widget::{column, container, row, text, tooltip};
use iced::{Alignment, Element, Length, Pixels, Theme};
use transitus_core::model::ForwardingFeature;
use transitus_ssh::events::{NegotiatedAlgorithms, SshEvent, SshWarning};
use transitus_ssh::forward::ForwardKind;
use transitus_ssh::profile::{LegacyReport, legacy_in_use};

use super::connect::ConnectionState;
use crate::widgets::key_button::key_button;
use crate::widgets::named_button::{tip, tip_element};
use crate::{strings, style};

/// Longest banner excerpt shown in the bar, in characters.
const MAX_BANNER_CHARS: usize = 240;

/// Which protocol a session speaks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Protocol {
    Ssh,
    Telnet,
    Serial,
    /// FTP or FTPS: a file session, which opens a file-manager tab and never has this bar.
    Ftp,
}

/// A standing security warning (see the module docs).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Warning {
    /// Telnet sends everything in cleartext (5-8), shown in every state.
    Unencrypted { message: &'static str },
    /// The algorithm profile offers legacy algorithms (5-3).
    LegacyProfile { summary: String },
    /// The connection negotiated legacy algorithms (5-3).
    LegacyNegotiated { names: Vec<&'static str> },
    /// Anything the SSH layer warned about (5-1, 5-2, 5-5, 5-6).
    Ssh(SshWarning),
    /// The session log stopped (3-6).
    SessionLog { error: String },
    /// A port forward of the session did not start (bound port, policy, server refusal, ...).
    Forward { forward: String, error: String },
    /// The admin policy turned a forwarding feature of the session off; it connects without it.
    ForwardingDenied(ForwardingFeature),
    /// The session has a port knock, but it reaches the server through a jump host or proxy,
    /// so no knock is sent for it.
    KnockNotSent,
}

impl Warning {
    /// The warning as the user sees it.
    pub fn text(&self) -> String {
        strings::session_warning(self)
    }

    fn same_slot(&self, other: &Self) -> bool {
        match (self, other) {
            // One slot per derived warning: the newest negotiation replaces the old list.
            (Self::LegacyNegotiated { .. }, Self::LegacyNegotiated { .. }) => true,
            _ => self == other,
        }
    }

    /// Whether showing `self` makes `other` stale: the newest answer to the trusted X11
    /// question is the only one that holds.
    fn supersedes(&self, other: &Self) -> bool {
        matches!(
            (self, other),
            (
                Self::Ssh(SshWarning::X11TrustedNotAllowed),
                Self::Ssh(SshWarning::X11TrustedForwardingEnabled)
            ) | (
                Self::Ssh(SshWarning::X11TrustedForwardingEnabled),
                Self::Ssh(SshWarning::X11TrustedNotAllowed)
            )
        )
    }
}

/// One session's status bar state. Plain data; see the module docs.
#[derive(Clone, Debug)]
pub struct SessionStatus {
    protocol: Protocol,
    /// `user@host:port`, `host:port` or the serial device.
    endpoint: String,
    /// `hop -> hop -> destination` when the session goes through a proxy chain.
    route: Option<String>,
    negotiated: Option<NegotiatedAlgorithms>,
    auth: Option<String>,
    banner: Option<String>,
    remote_echo: Option<bool>,
    exit_status: Option<u32>,
    warnings: Vec<Warning>,
    /// The port forwards running on the current connection.
    forwards: Vec<ForwardKind>,
}

impl SessionStatus {
    pub fn new(protocol: Protocol, endpoint: impl Into<String>) -> Self {
        let mut status = Self {
            protocol,
            endpoint: endpoint.into(),
            route: None,
            negotiated: None,
            auth: None,
            banner: None,
            remote_echo: None,
            exit_status: None,
            warnings: Vec::new(),
            forwards: Vec::new(),
        };
        if protocol == Protocol::Telnet {
            let warning = transitus_telnet::UNENCRYPTED_WARNING;
            status.warn(Warning::Unencrypted {
                message: warning.message,
            });
        }
        status
    }

    pub fn protocol(&self) -> Protocol {
        self.protocol
    }

    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    pub fn set_route(&mut self, route: Option<String>) {
        self.route = route;
    }

    pub fn route(&self) -> Option<&str> {
        self.route.as_deref()
    }

    pub fn negotiated(&self) -> Option<&NegotiatedAlgorithms> {
        self.negotiated.as_ref()
    }

    pub fn auth(&self) -> Option<&str> {
        self.auth.as_deref()
    }

    pub fn remote_echo(&self) -> Option<bool> {
        self.remote_echo
    }

    pub fn banner(&self) -> Option<&str> {
        self.banner.as_deref()
    }

    /// Every standing warning, oldest first.
    pub fn warnings(&self) -> &[Warning] {
        &self.warnings
    }

    /// The port forwards running now, oldest first.
    pub fn forwards(&self) -> &[ForwardKind] {
        &self.forwards
    }

    pub fn set_forwards(&mut self, forwards: Vec<ForwardKind>) {
        self.forwards = forwards;
    }

    /// Adds a warning unless the same one is already shown (a derived warning replaces its
    /// previous value in place, and a newer answer to the trusted X11 question removes the
    /// older opposite one).
    pub fn warn(&mut self, warning: Warning) {
        self.warnings.retain(|shown| !warning.supersedes(shown));
        match self.warnings.iter_mut().find(|w| w.same_slot(&warning)) {
            Some(existing) => *existing = warning,
            None => self.warnings.push(warning),
        }
    }

    /// The active algorithm profile's standing legacy warning (5-3).
    pub fn apply_legacy_report(&mut self, report: &LegacyReport) {
        if report.needs_warning() {
            self.warn(Warning::LegacyProfile {
                summary: report.summary(),
            });
        }
    }

    /// Takes in an SSH event.
    pub fn on_ssh_event(&mut self, event: &SshEvent) {
        match event {
            SshEvent::Banner(banner) => {
                let clean = clean_remote_text(banner, MAX_BANNER_CHARS);
                self.banner = (!clean.is_empty()).then_some(clean);
            }
            SshEvent::Negotiated(negotiated) => {
                let legacy = legacy_in_use(negotiated);
                if !legacy.is_empty() {
                    self.warn(Warning::LegacyNegotiated {
                        names: legacy.iter().map(|used| used.name).collect(),
                    });
                }
                if !negotiated.strict_kex {
                    self.warn(Warning::Ssh(SshWarning::StrictKexNotNegotiated));
                }
                self.negotiated = Some(negotiated.clone());
            }
            SshEvent::AuthAttempt { .. } => {}
            SshEvent::AuthSucceeded { label, .. } => {
                self.auth = Some(clean_remote_text(label, MAX_BANNER_CHARS));
            }
            SshEvent::Warning(warning) => self.warn(Warning::Ssh(warning.clone())),
            SshEvent::ExitStatus(status) => self.exit_status = Some(*status),
            SshEvent::SessionEnded { .. } => {}
        }
    }

    /// Telnet: whether the server echoes typed characters.
    pub fn set_remote_echo(&mut self, echo: bool) {
        self.remote_echo = Some(echo);
    }

    /// The summary line: protocol, endpoint, state, algorithms and auth.
    pub fn summary(&self, state: &ConnectionState) -> String {
        let mut parts = vec![
            strings::session_protocol_label(self.protocol).to_owned(),
            self.endpoint.clone(),
            strings::connection_state_label(state),
        ];
        if let Some(route) = &self.route {
            parts.push(strings::session_route(route));
        }
        if let Some(negotiated) = &self.negotiated {
            parts.push(strings::session_algorithms(negotiated));
        }
        if let Some(auth) = &self.auth {
            parts.push(strings::session_auth(auth));
        }
        if let Some(echo) = self.remote_echo {
            parts.push(strings::session_remote_echo(echo).to_owned());
        }
        if let Some(status) = self.exit_status {
            parts.push(strings::session_exit_status(status));
        }
        if state.is_disconnected() {
            parts.push(strings::SESSION_ENTER_RECONNECT.to_owned());
        }
        parts.join(strings::STATUS_SEPARATOR)
    }
}

/// What the user can do from the bar.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BarAction {
    Reconnect,
    Disconnect,
    /// Open or close the SFTP panel of an SSH session (the app owns the panel, see
    /// `session::sftp`).
    Sftp,
}

/// Whether the bar offers the SFTP panel, and which way.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SftpButton {
    /// Not an SSH session, or not connected.
    Hidden,
    /// The panel is closed: the button opens it.
    Open,
    /// The panel is open: the button closes it.
    Close,
}

impl SftpButton {
    /// The button an SSH session in `state` shows, given whether its panel is open.
    pub fn for_session(protocol: Protocol, state: &ConnectionState, panel_open: bool) -> Self {
        match (protocol, panel_open) {
            (Protocol::Ssh, true) => Self::Close,
            (Protocol::Ssh, false) if state.is_connected() => Self::Open,
            _ => Self::Hidden,
        }
    }
}

/// The actions the bar offers a session in `state`, in the order the buttons are drawn: the
/// SFTP toggle when [`SftpButton`] shows one, then Reconnect for a disconnected session or
/// Disconnect otherwise. The keyboard shortcuts for these actions (`chrome_keys`) apply only to
/// what this lists, so a shortcut never does what the bar would not offer.
pub fn offered_actions(state: &ConnectionState, sftp: SftpButton) -> Vec<BarAction> {
    let mut actions = Vec::new();
    if sftp != SftpButton::Hidden {
        actions.push(BarAction::Sftp);
    }
    actions.push(if state.is_disconnected() {
        BarAction::Reconnect
    } else {
        BarAction::Disconnect
    });
    actions
}

/// One of the bar's buttons: focusable, so Tab reaches it and Enter or Space press it.
pub fn action_button<'a, M: Clone + 'a>(
    action: BarAction,
    sftp: SftpButton,
    message: M,
) -> Element<'a, M> {
    let label = match action {
        BarAction::Reconnect => strings::SESSION_RECONNECT,
        BarAction::Disconnect => strings::SESSION_DISCONNECT,
        BarAction::Sftp if sftp == SftpButton::Close => strings::SESSION_SFTP_CLOSE,
        BarAction::Sftp => strings::SESSION_SFTP_OPEN,
    };
    let control = key_button(text(label).size(style::TEXT_SM))
        .padding([1, 8])
        .on_press(message);
    if action == BarAction::Reconnect {
        control.style(style::button_primary).into()
    } else {
        control.style(style::button_secondary).into()
    }
}

/// One line of bar text that is cut off at the end of the space it is given instead of
/// wrapping, with the whole text in a tip. Siblings of fixed width (buttons, the keyboard cue)
/// keep their room because only this takes the rest of the row.
pub struct ClippedLine {
    full: String,
    size: Pixels,
    style: Option<fn(&Theme) -> text::Style>,
}

impl ClippedLine {
    pub fn new(full: impl Into<String>, size: impl Into<Pixels>) -> Self {
        Self {
            full: full.into(),
            size: size.into(),
            style: None,
        }
    }

    pub fn style(mut self, style: fn(&Theme) -> text::Style) -> Self {
        self.style = Some(style);
        self
    }

    pub fn view<'a, M: 'a>(self) -> Element<'a, M> {
        let mut line = text(self.full.clone())
            .size(self.size)
            .width(Length::Fill)
            .wrapping(text::Wrapping::None);
        if let Some(style) = self.style {
            line = line.style(style);
        }
        tip(line, tip_element(&self.full), tooltip::Position::Top)
    }
}

/// The bar for one session: the summary line with its action buttons, then one line per
/// warning, then the banner excerpt.
pub fn view<'a, M: Clone + 'a>(
    status: &'a SessionStatus,
    state: &'a ConnectionState,
    sftp: SftpButton,
    on_action: impl Fn(BarAction) -> M,
) -> Element<'a, M> {
    let mut summary = row![ClippedLine::new(status.summary(state), style::TEXT_BASE).view()]
        .spacing(8)
        .align_y(Alignment::Center);
    for action in offered_actions(state, sftp) {
        summary = summary.push(action_button(action, sftp, on_action(action)));
    }
    let mut lines = column![summary].spacing(2);
    if !status.forwards().is_empty() {
        lines = lines.push(forwards_line(status.forwards()));
    }
    for warning in status.warnings() {
        lines = lines.push(
            ClippedLine::new(warning.text(), style::TEXT_BASE)
                .style(text::danger)
                .view(),
        );
    }
    if let Some(banner) = status.banner() {
        lines = lines.push(text(strings::session_banner(banner)).size(style::TEXT_SM));
    }
    container(lines)
        .padding([2, 8])
        .width(Length::Fill)
        .style(style::panel)
        .into()
}

/// The running forwards in one line, each in full in a list shown on hover.
fn forwards_line<'a, M: 'a>(forwards: &[ForwardKind]) -> Element<'a, M> {
    let mut list = column![].spacing(2);
    for forward in forwards {
        list = list.push(text(strings::session_forward_detail(forward)).size(style::TEXT_SM));
    }
    tip(
        text(strings::session_forwards(forwards)).size(style::TEXT_SM),
        container(list).padding(4).style(style::card),
        tooltip::Position::Top,
    )
}

/// Remote-supplied text made safe to show as plain text: control characters become spaces,
/// runs of whitespace collapse, and the result is cut to `max` characters.
pub fn clean_remote_text(input: &str, max: usize) -> String {
    let mut out = String::new();
    let mut last_space = true;
    for c in input.chars() {
        let c = if c.is_control() || c.is_whitespace() {
            ' '
        } else {
            c
        };
        if c == ' ' {
            if last_space {
                continue;
            }
            last_space = true;
        } else {
            last_space = false;
        }
        if out.chars().count() >= max {
            out.push('\u{2026}');
            break;
        }
        out.push(c);
    }
    out.trim_end().to_owned()
}

#[cfg(test)]
mod tests {
    use transitus_ssh::auth::AuthMethodKind;
    use transitus_ssh::profile::AlgorithmProfile;

    use super::*;

    fn negotiated(strict_kex: bool, host_key: &str) -> NegotiatedAlgorithms {
        NegotiatedAlgorithms {
            kex: "curve25519-sha256".into(),
            host_key: host_key.into(),
            cipher: "chacha20-poly1305@openssh.com".into(),
            client_mac: "none".into(),
            server_mac: "none".into(),
            strict_kex,
        }
    }

    #[test]
    fn legacy_and_terrapin_warnings_show_together_and_neither_replaces_the_other() {
        let mut status = SessionStatus::new(Protocol::Ssh, "alice@router:22");
        status.apply_legacy_report(&AlgorithmProfile::legacy_network_gear().legacy_report());

        status.on_ssh_event(&SshEvent::Warning(SshWarning::StrictKexNotNegotiated));
        status.on_ssh_event(&SshEvent::Negotiated(negotiated(false, "ssh-rsa")));
        status.on_ssh_event(&SshEvent::Warning(SshWarning::AgentForwardingEnabled));

        let warnings = status.warnings();
        assert!(
            warnings
                .iter()
                .any(|w| matches!(w, Warning::LegacyProfile { .. }))
        );
        assert!(warnings.iter().any(
            |w| matches!(w, Warning::LegacyNegotiated { names } if names.contains(&"ssh-rsa"))
        ));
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

    /// Every state's bar: Tab reaches each button and Enter or Space presses it, and the
    /// buttons are exactly the actions `offered_actions` lists (the ones the shortcuts use).
    #[test]
    fn the_bar_buttons_are_reached_and_pressed_from_the_keyboard() {
        use iced::keyboard::key::Named;

        use crate::panels::focus_probe::Probe;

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
            for key in [Named::Enter, Named::Space] {
                let mut probe = Probe::new(view(&status, &state, sftp, |action| action));
                let pressed: Vec<Vec<BarAction>> = probe.activate_each(key);
                let pressed: Vec<BarAction> = pressed
                    .into_iter()
                    .map(|messages| {
                        assert_eq!(messages.len(), 1, "one press, one action");
                        messages[0]
                    })
                    .collect();
                assert_eq!(pressed, expected, "{state:?} {sftp:?} {key:?}");
            }
        }
    }

    #[test]
    fn running_forwards_show_in_one_line_with_each_in_full_on_hover() {
        let mut status = SessionStatus::new(Protocol::Ssh, "alice@h:22");
        status.set_forwards(vec![
            ForwardKind::local(8080, "db", 5432),
            ForwardKind::remote(9000, "::1", 80),
            ForwardKind::dynamic(1080),
        ]);

        assert_eq!(
            strings::session_forwards(status.forwards()),
            "Forwards: L 8080 -> db:5432, R 9000 -> [::1]:80, D 1080"
        );
        let details: Vec<String> = status
            .forwards()
            .iter()
            .map(strings::session_forward_detail)
            .collect();
        assert_eq!(
            details,
            [
                "L 127.0.0.1:8080 -> db:5432",
                "R localhost:9000 on the server -> [::1]:80",
                "D 127.0.0.1:1080",
            ]
        );
        drop(view(
            &status,
            &ConnectionState::Connected,
            SftpButton::Open,
            |action| action,
        ));

        status.set_forwards(Vec::new());
        assert!(status.forwards().is_empty());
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
            crate::panels::row_cues::paint::laid_out_height(
                view(&status, &state, SftpButton::Open, |action| action),
                width,
            )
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
            drop(view(&status, &state, SftpButton::Open, |action| action));
        }
    }
}
