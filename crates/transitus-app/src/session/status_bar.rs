//! The session segment of the status bar: protocol, endpoint and route, connection state, for
//! SSH the negotiated algorithms and the auth method, and the session's standing security
//! warnings.
//!
//! # Warnings are persistent
//!
//! Every phase-5 security control has a user-facing half here (unencrypted Telnet, Terrapin /
//! strict KEX, legacy algorithms, agent forwarding, trusted X11, non-loopback forwards, ...).
//! [`SessionStatus`] keeps each warning for the life of the tab: a warning is never replaced
//! by another one, never dismissed and never cleared by a reconnect (except the policy notice,
//! which describes the connection it was raised for), and the status bar counts all of
//! them in a pill whenever the session's tab is active (the pill opens a window listing
//! them). Warnings are deduplicated by what they say, so a reconnect that raises the same
//! condition again does not repeat it. Derived
//! warnings (the legacy algorithms actually negotiated) are recomputed from the latest
//! negotiation and keep their own slot.
//!
//! Remote text (banner, reasons) is shown as plain text with control characters removed; it
//! never goes through the terminal emulator.

use iced::widget::{column, container, row, text, tooltip};
use iced::{Alignment, Element, Length, Pixels, Theme};
use transitus_core::model::ForwardingFeature;
use transitus_core::settings::Tightened;
use transitus_ssh::events::{NegotiatedAlgorithms, SshEvent, SshWarning};
use transitus_ssh::forward::ForwardKind;
use transitus_ssh::profile::{LegacyReport, legacy_in_use};
use transitus_ssh::transfer::paths::is_bidi_control;

use super::connect::ConnectionState;
use crate::widgets::icon::Icon;
use crate::widgets::key_button::key_button;
use crate::widgets::named_button::{tip, tip_element};
use crate::widgets::ui::ButtonKind;
use crate::{strings, style};

/// The id of the Details button, which the popup gives focus back to when it closes.
pub const DETAILS_BUTTON: &str = "session-details-button";
/// The scope of the details popup.
pub const DETAILS_POPUP: &str = "session-details";
/// The id of the warnings pill.
pub const WARNINGS_PILL: &str = "session-warnings-pill";

/// Longest banner excerpt shown in the bar, in characters.
const MAX_BANNER_CHARS: usize = 240;

/// Which protocol a session speaks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Protocol {
    Ssh,
    Telnet,
    Serial,
    /// The user's shell on this computer.
    LocalShell,
    /// FTP or FTPS: a file session, which opens a file-manager tab and never has this bar.
    Ftp,
}

/// A standing security warning (see the module docs).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Warning {
    /// Telnet sends everything in cleartext, shown in every state.
    Unencrypted { message: &'static str },
    /// The algorithm profile offers legacy algorithms.
    LegacyProfile { summary: String },
    /// The connection negotiated legacy algorithms.
    LegacyNegotiated { names: Vec<&'static str> },
    /// Anything the SSH layer warned about.
    Ssh(SshWarning),
    /// The session log stopped.
    SessionLog { error: String },
    /// A port forward of the session did not start (bound port, policy, server refusal, ...).
    Forward { forward: String, error: String },
    /// The admin policy turned a forwarding feature of the session off; it connects without it.
    ForwardingDenied(ForwardingFeature),
    /// The session has a port knock, but it reaches the server through a jump host or proxy,
    /// so no knock is sent for it.
    KnockNotSent,
    /// The session has a port knock, but the admin policy forbids knocking, so none is sent.
    KnockDenied,
    /// A policy change forbade something this connection still has; a reconnect resolves the
    /// policy again and removes it.
    PolicyTightened(Tightened),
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

    /// Drops the warnings that a policy change made about the previous connection.
    pub fn clear_policy_tightened(&mut self) {
        self.warnings
            .retain(|warning| !matches!(warning, Warning::PolicyTightened(_)));
    }

    /// The active algorithm profile's standing legacy warning.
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
            SshEvent::SigningIn { .. } | SshEvent::AuthAttempt { .. } => {}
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

/// What the user can do from the session: the actions its shortcuts and tab menu offer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BarAction {
    Reconnect,
    /// Shortcut and tab menu only.
    Disconnect,
    /// Open or close the SFTP panel of an SSH session (the app owns the panel, see
    /// `session::sftp`). Shortcut, tab menu and the SFTP launcher tab only.
    Sftp,
    /// Open the popup with every warning, forward and the banner; the app owns it. It has no
    /// shortcut and [`offered_actions`] does not list it.
    Details,
}

/// Whether the SFTP launcher offers the SFTP panel, and which way.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SftpButton {
    /// Not an SSH session, or not connected.
    Hidden,
    /// The panel is closed: the launcher opens it.
    Open,
    /// The panel is open: the launcher closes it.
    Close,
}

impl SftpButton {
    /// The launcher button for an SSH session in `state`, given whether its panel is open.
    pub fn for_session(protocol: Protocol, state: &ConnectionState, panel_open: bool) -> Self {
        match (protocol, panel_open) {
            (Protocol::Ssh, true) => Self::Close,
            (Protocol::Ssh, false) if state.is_connected() => Self::Open,
            _ => Self::Hidden,
        }
    }
}

/// The actions a session in `state` offers: the SFTP toggle when [`SftpButton`] shows one,
/// then Reconnect for a disconnected session or Disconnect otherwise. The keyboard shortcuts
/// and the tab menu apply only to what this lists.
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

/// One line of bar text that is cut off at the end of the space it is given instead of
/// wrapping, with the whole text in a tip. Siblings of fixed width (buttons, the keyboard cue)
/// keep their room because only this takes the rest of the row.
pub struct ClippedLine {
    full: String,
    size: Pixels,
    style: Option<fn(&Theme) -> text::Style>,
    width: Length,
    tip: Option<Vec<String>>,
}

impl ClippedLine {
    pub fn new(full: impl Into<String>, size: impl Into<Pixels>) -> Self {
        Self {
            full: full.into(),
            size: size.into(),
            style: None,
            width: Length::Fill,
            tip: None,
        }
    }

    pub fn style(mut self, style: fn(&Theme) -> text::Style) -> Self {
        self.style = Some(style);
        self
    }

    /// The room the line takes in its row, `Fill` unless set.
    pub fn width(mut self, width: Length) -> Self {
        self.width = width;
        self
    }

    /// Shows `lines`, one under the other, in the tip instead of the line's own text.
    pub fn tip_lines(mut self, lines: Vec<String>) -> Self {
        self.tip = Some(lines);
        self
    }

    pub fn view<'a, M: 'a>(self) -> Element<'a, M> {
        let mut line = text(self.full.clone())
            .size(self.size)
            .width(self.width)
            .wrapping(text::Wrapping::None);
        if let Some(style) = self.style {
            line = line.style(style);
        }
        let hover = match &self.tip {
            Some(lines) => lines_tip(lines),
            None => tip_element(&self.full),
        };
        tip(line, hover, tooltip::Position::Top)
    }
}

/// A tip listing `lines` one under the other.
fn lines_tip<'a, M: 'a>(lines: &[String]) -> Element<'a, M> {
    let mut list = column![].spacing(2);
    for line in lines {
        list = list.push(text(line.clone()).size(style::TEXT_SM));
    }
    container(list).padding(4).style(style::chip).into()
}

/// What a session says about itself: the full summary, every standing warning, the running port
/// forwards and the server banner. The segment shows a part of it on one line; the rest is in
/// tips and the details popup.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SessionDetails {
    summary: String,
    /// Connection, security and session facts as `label: value` lines under a heading.
    sections: Vec<DetailSection>,
    warnings: Vec<String>,
    /// One forward per entry, in full.
    forwards: Vec<String>,
    banner: Option<String>,
}

/// One headed group of `label: value` lines in the details.
#[derive(Clone, Debug, PartialEq, Eq)]
struct DetailSection {
    heading: &'static str,
    lines: Vec<String>,
}

impl SessionDetails {
    pub fn new(summary: impl Into<String>) -> Self {
        Self {
            summary: summary.into(),
            ..Self::default()
        }
    }

    /// Adds a section of labelled rows. A row without a value is left out, and a section left
    /// with no row is not added.
    pub fn section(
        mut self,
        heading: &'static str,
        rows: impl IntoIterator<Item = (&'static str, Option<String>)>,
    ) -> Self {
        let lines: Vec<String> = rows
            .into_iter()
            .filter_map(|(label, value)| Some(strings::session_detail_row(label, &value?)))
            .collect();
        if !lines.is_empty() {
            self.sections.push(DetailSection { heading, lines });
        }
        self
    }

    /// The `label: value` lines of the section under `heading`, for tests.
    #[cfg(test)]
    pub(crate) fn lines_of(&self, heading: &str) -> Option<&[String]> {
        self.sections
            .iter()
            .find(|section| section.heading == heading)
            .map(|section| section.lines.as_slice())
    }

    /// The details of an SSH, Telnet, Serial or local shell session in `state`.
    pub fn of(status: &SessionStatus, state: &ConnectionState) -> Self {
        let negotiated = status.negotiated();
        let encryption = (status.protocol() == Protocol::Telnet)
            .then(|| strings::SESSION_DETAIL_UNENCRYPTED.to_owned());
        Self::new(status.summary(state))
            .section(
                strings::SESSION_DETAILS_CONNECTION,
                [
                    (
                        strings::SESSION_DETAIL_PROTOCOL,
                        Some(strings::session_protocol_label(status.protocol()).to_owned()),
                    ),
                    (
                        strings::SESSION_DETAIL_ENDPOINT,
                        Some(status.endpoint().to_owned()),
                    ),
                    (
                        strings::SESSION_DETAIL_ROUTE,
                        status.route().map(str::to_owned),
                    ),
                    (
                        strings::SESSION_DETAIL_STATE,
                        Some(strings::connection_state_label(state)),
                    ),
                ],
            )
            .section(
                strings::SESSION_DETAILS_SECURITY,
                [
                    (strings::SESSION_DETAIL_ENCRYPTION, encryption),
                    (
                        strings::SESSION_DETAIL_KEX,
                        negotiated.map(|n| n.kex.clone()),
                    ),
                    (
                        strings::SESSION_DETAIL_HOST_KEY_ALGORITHM,
                        negotiated.map(|n| n.host_key.clone()),
                    ),
                    (
                        strings::SESSION_DETAIL_HOST_KEY_FINGERPRINT,
                        negotiated.and_then(|n| n.host_key_fingerprint.clone()),
                    ),
                    (
                        strings::SESSION_DETAIL_CIPHER,
                        negotiated.map(|n| n.cipher.clone()),
                    ),
                    (
                        strings::SESSION_DETAIL_MACS,
                        negotiated.map(|n| strings::session_macs(&n.client_mac, &n.server_mac)),
                    ),
                    (
                        strings::SESSION_DETAIL_STRICT_KEX,
                        negotiated.map(|n| strings::session_detail_flag(n.strict_kex).to_owned()),
                    ),
                    (
                        strings::SESSION_DETAIL_AUTH,
                        status.auth().map(str::to_owned),
                    ),
                    (
                        strings::SESSION_DETAIL_REMOTE_ECHO,
                        status
                            .remote_echo()
                            .map(|echo| strings::session_remote_echo(echo).to_owned()),
                    ),
                ],
            )
            .section(
                strings::SESSION_DETAILS_SESSION,
                [(
                    strings::SESSION_DETAIL_EXIT_STATUS,
                    status.exit_status.map(|code| code.to_string()),
                )],
            )
            .with_lists(status)
    }

    fn with_lists(mut self, status: &SessionStatus) -> Self {
        self.warnings = status.warnings().iter().map(Warning::text).collect();
        self.forwards = status
            .forwards()
            .iter()
            .map(strings::session_forward_detail)
            .collect();
        self.banner = status.banner().map(str::to_owned);
        self
    }

    pub fn warnings(mut self, warnings: impl IntoIterator<Item = String>) -> Self {
        self.warnings = warnings.into_iter().collect();
        self
    }

    /// The standing warnings, in full; the status bar shows them as a pill and a window.
    pub fn warning_lines(&self) -> &[String] {
        &self.warnings
    }

    /// Whether there is more than the summary and the warnings to show: a forward or a banner.
    pub fn has_more(&self) -> bool {
        !(self.forwards.is_empty() && self.banner.is_none())
    }

    /// The summary tip: the summary, then each forward, then the banner.
    fn summary_tip(&self) -> Vec<String> {
        let mut lines = vec![self.summary.clone()];
        lines.extend(self.forwards.iter().cloned());
        lines.extend(self.banner.as_deref().map(strings::session_banner));
        lines
    }

    /// Everything in full, in headed sections: the summary, the warnings in the danger color,
    /// the forwards and the banner; a section with nothing in it is left out.
    pub fn view<'a, M: 'a>(&self) -> Element<'a, M> {
        let section = |heading: &'static str, lines: &[String], danger: bool| {
            let mut block = column![
                text(heading)
                    .size(style::TEXT_SM)
                    .style(crate::theme::secondary_text)
            ]
            .spacing(2);
            for line in lines {
                let line = text(line.clone()).size(style::TEXT_BASE);
                block = block.push(if danger {
                    line.style(text::danger)
                } else {
                    line
                });
            }
            Element::from(block)
        };
        let mut sections = column![section(
            strings::SESSION_DETAILS_SUMMARY,
            std::slice::from_ref(&self.summary),
            false
        )]
        .spacing(style::SPACE_SM);
        for group in &self.sections {
            sections = sections.push(section(group.heading, &group.lines, false));
        }
        if !self.warnings.is_empty() {
            sections = sections.push(section(
                strings::SESSION_DETAILS_WARNINGS,
                &self.warnings,
                true,
            ));
        }
        if !self.forwards.is_empty() {
            sections = sections.push(section(
                strings::SESSION_DETAILS_FORWARDS,
                &self.forwards,
                false,
            ));
        }
        if let Some(banner) = &self.banner {
            sections = sections.push(section(
                strings::SESSION_DETAILS_BANNER,
                std::slice::from_ref(banner),
                false,
            ));
        }
        sections.into()
    }
}

/// The session's one line of the status bar: an optional leading control, the summary, a Details
/// button when there is more to read (the warnings are the pill). Every part is one line, so the height never depends on the session.
pub struct SessionSegment<'a, M> {
    details: SessionDetails,
    lead: Option<Element<'a, M>>,
    on_details: Option<M>,
}

impl<'a, M: Clone + 'a> SessionSegment<'a, M> {
    pub fn new(details: SessionDetails) -> Self {
        Self {
            details,
            lead: None,
            on_details: None,
        }
    }

    /// A control drawn before the summary (the RDP keyboard cue).
    pub fn lead(mut self, lead: Element<'a, M>) -> Self {
        self.lead = Some(lead);
        self
    }

    /// What the Details button sends; the button is drawn when there is something more to read
    /// and cannot be pressed without a message.
    pub fn on_details(mut self, message: M) -> Self {
        self.on_details = Some(message);
        self
    }

    /// The height of the Details button, kept by every line so a session without one is as tall.
    fn line_height() -> f32 {
        text::LineHeight::default()
            .to_absolute(Pixels(style::TEXT_SM))
            .0
            + 2.0
    }

    pub fn view(self) -> Element<'a, M> {
        let details = self.details;
        let mut line = row![]
            .spacing(8)
            .align_y(Alignment::Center)
            .height(Self::line_height());
        if let Some(lead) = self.lead {
            line = line.push(lead);
        }
        // Clipped to its own cell: a layer draws all its text after all its quads, so unwrapped
        // text that outran the cell would be drawn over the button.
        line = line.push(
            container(
                ClippedLine::new(details.summary.clone(), style::TEXT_BASE)
                    .tip_lines(details.summary_tip())
                    .view(),
            )
            .width(Length::Fill)
            .clip(true),
        );
        if details.has_more() {
            line = line.push(details_button(self.on_details));
        }
        line.into()
    }
}

fn details_button<'a, M: Clone + 'a>(message: Option<M>) -> Element<'a, M> {
    key_button(
        row![
            Icon::Info.view(style::TEXT_SM),
            text(strings::SESSION_DETAILS)
                .size(style::TEXT_SM)
                .wrapping(text::Wrapping::None)
        ]
        .spacing(4)
        .align_y(Alignment::Center),
    )
    .padding([1, 8])
    .on_press_maybe(message)
    .id(DETAILS_BUTTON)
    .style(ButtonKind::Secondary.style())
    .into()
}

/// The segment for one session, for the application status bar.
pub fn view<'a, M: Clone + 'a>(
    status: &'a SessionStatus,
    state: &'a ConnectionState,
    on_action: impl Fn(BarAction) -> M,
) -> Element<'a, M> {
    SessionSegment::new(SessionDetails::of(status, state))
        .on_details(on_action(BarAction::Details))
        .view()
}

/// Remote-supplied text made safe to show as plain text: control characters become spaces,
/// bidirectional controls are dropped (they could reorder the text to look like something
/// else), runs of whitespace collapse, and the result is cut to `max` characters.
pub fn clean_remote_text(input: &str, max: usize) -> String {
    let mut out = String::new();
    let mut last_space = true;
    for c in input.chars().filter(|&c| !is_bidi_control(c)) {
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
            cipher: "chacha20-poly1305@openssh.com".into(),
            client_mac: "none".into(),
            server_mac: "none".into(),
            strict_kex,
            host_key_fingerprint: None,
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
            let shown = texts(view(&status, &state, |action| action));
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

        assert!(details.has_more());
        assert_eq!(
            details.summary_tip(),
            [
                status.summary(&state),
                "L 127.0.0.1:8080 -> db:5432".to_owned(),
                "R localhost:9000 on the server -> [::1]:80".to_owned(),
                "D 127.0.0.1:1080".to_owned(),
            ]
        );
        status.set_forwards(Vec::new());
        assert!(!SessionDetails::of(&status, &state).has_more());
    }

    /// The popup body: every warning, forward and the banner in full under their headings, and
    /// no heading for a section with nothing in it.
    #[test]
    fn the_details_view_lists_the_sections_in_full_and_omits_the_empty_ones() {
        use crate::credential_origin::probe::texts;

        let mut status = crowded_status();
        status.on_ssh_event(&SshEvent::Banner("Welcome to the box".into()));
        let state = ConnectionState::Connected;
        let details = SessionDetails::of(&status, &state);

        let shown = texts(details.view::<()>());

        let mut expected = vec![
            strings::SESSION_DETAILS_SUMMARY.to_owned(),
            status.summary(&state),
        ];
        for heading in [
            strings::SESSION_DETAILS_CONNECTION,
            strings::SESSION_DETAILS_SECURITY,
        ] {
            expected.push(heading.to_owned());
            expected.extend(details.lines_of(heading).expect("section").to_vec());
        }
        expected.push(strings::SESSION_DETAILS_WARNINGS.to_owned());
        expected.extend(status.warnings().iter().map(Warning::text));
        expected.push(strings::SESSION_DETAILS_FORWARDS.to_owned());
        expected.extend(
            status
                .forwards()
                .iter()
                .map(strings::session_forward_detail),
        );
        expected.push(strings::SESSION_DETAILS_BANNER.to_owned());
        expected.push("Welcome to the box".to_owned());
        assert_eq!(shown, expected);

        let plain = SessionDetails::of(&SessionStatus::new(Protocol::Ssh, "h:22"), &state);
        let mut expected = vec![
            strings::SESSION_DETAILS_SUMMARY.to_owned(),
            plain.summary.clone(),
            strings::SESSION_DETAILS_CONNECTION.to_owned(),
        ];
        expected.extend(
            plain
                .lines_of(strings::SESSION_DETAILS_CONNECTION)
                .expect("connection")
                .to_vec(),
        );
        assert_eq!(texts(plain.view::<()>()), expected);
    }

    fn row(label: &str, value: &str) -> String {
        strings::session_detail_row(label, value)
    }

    fn algorithms(fingerprint: Option<&str>) -> NegotiatedAlgorithms {
        NegotiatedAlgorithms {
            kex: "curve25519-sha256".into(),
            host_key: "ssh-ed25519".into(),
            cipher: "chacha20-poly1305@openssh.com".into(),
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
                        "chacha20-poly1305@openssh.com"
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
        let height = |status: &SessionStatus| natural_height(view(status, &state, |action| action));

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
        let shown = texts(view(&crowded, &state, |action| action));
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
        assert!(
            !plain.has_more(),
            "a warning alone is not a reason for Details"
        );
    }

    #[test]
    fn the_details_button_is_there_exactly_when_there_is_more_than_the_summary() {
        use iced::keyboard::key::Named;

        use crate::panels::focus_probe::Probe;

        let state = ConnectionState::Connected;
        let mut banner = SessionStatus::new(Protocol::Ssh, "alice@h:22");
        banner.on_ssh_event(&SshEvent::Banner("Welcome".into()));
        let mut forwards = SessionStatus::new(Protocol::Ssh, "alice@h:22");
        forwards.set_forwards(vec![ForwardKind::dynamic(1080)]);
        let cases = [
            (SessionStatus::new(Protocol::Ssh, "alice@h:22"), false),
            (SessionStatus::new(Protocol::Telnet, "switch:23"), false),
            (banner, true),
            (forwards, true),
        ];
        for (status, has_details) in cases {
            for key in [Named::Enter, Named::Space] {
                let mut probe = Probe::new(view(&status, &state, |a| a));
                let pressed: Vec<BarAction> = probe
                    .activate_each(key)
                    .into_iter()
                    .map(|messages| messages[0])
                    .collect();
                let expected = if has_details {
                    vec![BarAction::Details]
                } else {
                    Vec::new()
                };
                assert_eq!(pressed, expected, "{:?} {key:?}", status.protocol());
            }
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
            crate::panels::row_cues::paint::laid_out_height(
                view(&status, &state, |action| action),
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
            drop(view(&status, &state, |action| action));
        }
    }
}
