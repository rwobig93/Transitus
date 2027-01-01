//! The session segment of the status bar: protocol, endpoint and route, connection state, for
//! SSH the negotiated algorithms and the auth method, and the session's standing security
//! warnings.
//!
//! # Warnings are persistent
//!
//! Every security control has a user-facing half here (unencrypted Telnet, Terrapin /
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
use transitus_ssh::profile::legacy_in_use;
use transitus_ssh::transfer::paths::is_bidi_control;

use super::connect::ConnectionState;
use crate::chrome_keys::Chord;
use crate::widgets::icon::Icon;
use crate::widgets::key_button::key_button;
use crate::widgets::named_button::{tip, tip_element};
use crate::widgets::ui::ButtonKind;
use crate::{strings, style};

/// The id of the Details button.
pub const DETAILS_BUTTON: &str = "session-details-button";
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

    /// Takes in an SSH event.
    pub fn on_ssh_event(&mut self, event: &SshEvent) {
        match event {
            SshEvent::Banner(banner) => {
                let clean = clean_remote_text(banner, MAX_BANNER_CHARS);
                self.banner = (!clean.is_empty()).then_some(clean);
            }
            SshEvent::Negotiated(negotiated) => {
                let legacy = legacy_in_use(negotiated);
                if legacy.is_empty() {
                    self.warnings
                        .retain(|w| !matches!(w, Warning::LegacyNegotiated { .. }));
                } else {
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
    /// Make the display of an RDP session hold the keyboard (`true`) or not (the capture pill
    /// asks for the opposite of what it shows); the app owns the workspace. It has no tab menu
    /// entry and [`offered_actions`] does not list it.
    SetKeyboard(bool),
}

impl BarAction {
    /// The status bar action a chrome chord triggers, for the session chords.
    pub const fn for_chord(chord: Chord) -> Option<Self> {
        match chord {
            Chord::Reconnect => Some(Self::Reconnect),
            Chord::Disconnect => Some(Self::Disconnect),
            Chord::Sftp => Some(Self::Sftp),
            Chord::Settings
            | Chord::Workspace
            | Chord::ProfileEditors
            | Chord::ConnectBar
            | Chord::View => None,
        }
    }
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
/// tips and the details window.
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
                        negotiated.map(|n| {
                            strings::session_directions(&n.client_cipher, &n.server_cipher)
                        }),
                    ),
                    (
                        strings::SESSION_DETAIL_MACS,
                        negotiated
                            .map(|n| strings::session_directions(&n.client_mac, &n.server_mac)),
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

    /// Adds `lines` to the warnings, leaving out those already listed.
    pub fn add_warnings(mut self, lines: impl IntoIterator<Item = String>) -> Self {
        for line in lines {
            if !self.warnings.contains(&line) {
                self.warnings.push(line);
            }
        }
        self
    }

    /// The standing warnings, in full; the status bar shows them as a pill and a window.
    pub fn warning_lines(&self) -> &[String] {
        &self.warnings
    }

    /// The summary tip: the summary, then each forward, then the banner.
    fn summary_tip(&self) -> Vec<String> {
        let mut lines = vec![self.summary.clone()];
        lines.extend(self.forwards.iter().cloned());
        lines.extend(self.banner.as_deref().map(strings::session_banner));
        lines
    }

    /// Everything in full as headed texts: the summary, the facts, the warnings, the forwards
    /// and the banner; a section with nothing in it is left out.
    pub fn texts(&self) -> Vec<DetailText> {
        let mut texts = vec![DetailText::new(
            strings::SESSION_DETAILS_SUMMARY,
            std::slice::from_ref(&self.summary),
            false,
        )];
        texts.extend(
            self.sections
                .iter()
                .map(|group| DetailText::new(group.heading, &group.lines, false)),
        );
        if !self.warnings.is_empty() {
            texts.push(DetailText::new(
                strings::SESSION_DETAILS_WARNINGS,
                &self.warnings,
                true,
            ));
        }
        if !self.forwards.is_empty() {
            texts.push(DetailText::new(
                strings::SESSION_DETAILS_FORWARDS,
                &self.forwards,
                false,
            ));
        }
        if let Some(banner) = &self.banner {
            texts.push(DetailText::new(
                strings::SESSION_DETAILS_BANNER,
                std::slice::from_ref(banner),
                false,
            ));
        }
        texts
    }
}

/// One headed section of the details as the text the details window shows and copies.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DetailText {
    pub heading: &'static str,
    /// The lines of the section, one per line.
    pub text: String,
    /// Whether the section is a warning, drawn in the danger color.
    pub danger: bool,
}

impl DetailText {
    fn new(heading: &'static str, lines: &[String], danger: bool) -> Self {
        Self {
            heading,
            text: lines.join("\n"),
            danger,
        }
    }
}

/// The session's one line of the status bar: an optional leading control and the summary (the
/// warnings are the pill and the Details button is the bar's own). Every part is one line, so
/// the height never depends on the session.
pub struct SessionSegment<'a, M> {
    details: SessionDetails,
    lead: Option<Element<'a, M>>,
}

impl<'a, M: 'a> SessionSegment<'a, M> {
    pub fn new(details: SessionDetails) -> Self {
        Self {
            details,
            lead: None,
        }
    }

    /// A control drawn before the summary (the RDP keyboard cue).
    pub fn lead(mut self, lead: Element<'a, M>) -> Self {
        self.lead = Some(lead);
        self
    }

    /// The height of the Details button, kept by every line so the bar is as tall without one.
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
        // text that outran the cell would be drawn over what follows.
        line = line.push(
            container(
                ClippedLine::new(details.summary.clone(), style::TEXT_BASE)
                    .tip_lines(details.summary_tip())
                    .view(),
            )
            .width(Length::Fill)
            .clip(true),
        );
        line.into()
    }
}

/// The Details button; it cannot be pressed without a message.
pub fn details_button<'a, M: Clone + 'a>(message: Option<M>) -> Element<'a, M> {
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
pub fn view<'a, M: 'a>(status: &'a SessionStatus, state: &'a ConnectionState) -> Element<'a, M> {
    SessionSegment::new(SessionDetails::of(status, state)).view()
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
mod tests;
