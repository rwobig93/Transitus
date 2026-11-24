//! What an RDP tab says about itself: the status bar segment and its actions, the details
//! window, the standing warnings, and the warnings a stricter policy adds to live sessions.

use std::borrow::Cow;

use iced::{Element, window};
use transitus_core::model::RdpSecurity;
use transitus_core::settings::Tightened;

use super::{Entry, Message, RdpSessions};
use crate::session::connect::ConnectionState;
use crate::session::status_bar::{
    BarAction, SessionDetails, SessionSegment, SftpButton, offered_actions,
};
use crate::strings;
use crate::widgets::remote_display::{self, RemoteDisplay};
use crate::window_modes::WindowModes;
use crate::workspace::TabId;

impl RdpSessions {
    /// The status bar segment of `window's active tab when it is an RDP tab.
    pub fn segment(
        &self,
        windows: &WindowModes,
        window: window::Id,
    ) -> Option<Element<'_, Message>> {
        let workspace = windows.workspace(window)?;
        let tab = workspace.active_tab()?.id();
        let entry = self.entries.get(&tab)?;
        let cue = entry.keyboard_cue(workspace.active_tab()?.content().display());
        Some(segment_view(tab, entry, cue))
    }

    /// What RDP tab `tab` says about itself, if it is an RDP tab (the details window).
    pub fn details(&self, tab: TabId) -> Option<SessionDetails> {
        Some(entry_details(self.entries.get(&tab)?))
    }

    /// The actions the status bar of RDP tab `tab` offers (none when `tab` is not an RDP tab);
    /// the keyboard shortcuts act only on these.
    pub fn offered_actions(&self, tab: TabId) -> Vec<BarAction> {
        self.entries.get(&tab).map_or_else(Vec::new, |entry| {
            offered_actions(entry.connection.state(), SftpButton::Hidden)
        })
    }

    /// Warns every connected session that holds a feature a policy change just forbade; none is
    /// disconnected. A reconnect resolves the policy again and drops the warning.
    pub fn policy_tightened(&mut self, tightened: &[Tightened]) {
        for entry in self.entries.values_mut() {
            for &gate in tightened {
                if entry.uses(gate) && !entry.tightened.contains(&gate) {
                    entry.tightened.push(gate);
                }
            }
        }
    }
}

impl Entry {
    /// The certificate of the current connection as `sha256:<hex>`, once connected.
    pub(super) fn certificate_fingerprint(&self) -> Option<String> {
        self.certificate
            .as_ref()
            .map(|fingerprint| format!("{fingerprint:?}"))
    }

    /// The summary line: protocol, endpoint, state, security, route, desktop, reconnect attempt.
    pub(super) fn summary(&self) -> String {
        let state = self.connection.state();
        let mut parts = vec![
            strings::RDP_PROTOCOL_LABEL.to_owned(),
            self.target.endpoint(),
        ];
        if let Some(endpoint) = &self.redirected {
            parts.push(strings::rdp_redirected(endpoint));
        }
        parts.push(strings::connection_state_label(state));
        parts.push(strings::rdp_security_label(self.security()).to_owned());
        if let Some(route) = self.target.route() {
            parts.push(strings::session_route(&route));
        }
        if let Some((width, height, scale)) = self.desktop {
            parts.push(strings::rdp_desktop(width, height, scale));
        }
        if let Some((rp_id, touch)) = self.webauthn.current() {
            parts.push(if touch {
                strings::rdp_webauthn_touch_status(rp_id)
            } else {
                strings::rdp_webauthn_status(rp_id)
            });
        }
        if let Some(setup) = &self.monitors {
            parts.push(strings::rdp_on_monitors(setup.layout.len(), setup.span));
        }
        if let (ConnectionState::Reconnecting, Some((attempt, max))) = (state, self.reconnect) {
            parts.push(strings::rdp_reconnect_attempt(attempt, max));
        }
        parts.join(strings::STATUS_SEPARATOR)
    }

    /// The security the session connects with: its own choice, or TLS only while it signs in
    /// with its smart card.
    fn security(&self) -> RdpSecurity {
        if self.channels.signs_in_with_card() {
            RdpSecurity::TlsOnly
        } else {
            self.target.security
        }
    }

    /// The keyboard cue of the status bar: whether `display` holds the keyboard, shown
    /// while the session is up and the drawn desktop is the tab body (not on its monitor
    /// windows).
    pub(super) fn keyboard_cue(&self, display: Option<&RemoteDisplay>) -> Option<bool> {
        let display = display?;
        (self.connection.state().is_connected() && self.first_frame && self.group.is_none())
            .then(|| display.has_keyboard())
    }

    /// The standing warnings, shown in every state for the life of the tab.
    pub(super) fn warnings(&self) -> Vec<Cow<'static, str>> {
        let mut warnings = Vec::new();
        if self.security() == RdpSecurity::TlsOnly {
            warnings.push(Cow::Borrowed(strings::RDP_NLA_OFF_WARNING));
        }
        if self.channels.signs_in_with_card() {
            warnings.push(Cow::Borrowed(strings::RDP_SMARTCARD_SIGN_IN_WARNING));
        }
        if self.channels.shares_drive_read_only() {
            warnings.push(Cow::Borrowed(strings::RDP_DRIVE_SHARED_READ_ONLY_WARNING));
        } else if self.channels.shares_drive() {
            warnings.push(Cow::Borrowed(strings::RDP_DRIVE_SHARED_WARNING));
        }
        if self.channels.shares_smartcard() {
            warnings.push(Cow::Borrowed(strings::RDP_SMARTCARD_SHARED_WARNING));
        }
        let limited = self.channels.gateway_limits();
        if limited.clipboard_off {
            warnings.push(Cow::Borrowed(strings::RDP_GATEWAY_CLIPBOARD_OFF_WARNING));
        }
        if limited.drive_off {
            warnings.push(Cow::Borrowed(strings::RDP_GATEWAY_DRIVE_OFF_WARNING));
        }
        if limited.webauthn_off {
            warnings.push(Cow::Borrowed(strings::RDP_GATEWAY_WEBAUTHN_OFF_WARNING));
        }
        if self.channels.webauthn_unavailable() {
            warnings.push(Cow::Borrowed(strings::RDP_WEBAUTHN_UNAVAILABLE_WARNING));
        }
        if self.channels.webauthn_unsupported() {
            warnings.push(Cow::Borrowed(strings::RDP_WEBAUTHN_UNSUPPORTED_WARNING));
        }
        if let Some(reason) = self.channels.h264_unavailable() {
            warnings.push(Cow::Owned(strings::rdp_h264_unavailable(reason)));
        }
        if let Some(reason) = &self.graphics_fallback {
            warnings.push(Cow::Owned(strings::rdp_graphics_pipeline_failed(reason)));
        }
        warnings.extend(
            self.webauthn
                .blocked()
                .iter()
                .map(|rp_id| Cow::Owned(strings::rdp_webauthn_site_blocked(rp_id))),
        );
        warnings.extend(
            self.tightened
                .iter()
                .map(|&tightened| Cow::Owned(strings::policy_tightened(tightened))),
        );
        warnings
    }

    /// Whether this connected session holds what `tightened` now forbids.
    fn uses(&self, tightened: Tightened) -> bool {
        self.connection.state().is_connected()
            && match tightened {
                Tightened::RdpTlsOnly => self.security() == RdpSecurity::TlsOnly,
                other => self.channels.uses(other),
            }
    }
}

/// What an RDP tab says about itself: its summary and standing warnings.
fn entry_details(entry: &Entry) -> SessionDetails {
    SessionDetails::new(entry.summary())
        .section(
            strings::SESSION_DETAILS_CONNECTION,
            [
                (
                    strings::SESSION_DETAIL_PROTOCOL,
                    Some(strings::RDP_PROTOCOL_LABEL.to_owned()),
                ),
                (
                    strings::SESSION_DETAIL_ENDPOINT,
                    Some(entry.target.endpoint()),
                ),
                (strings::SESSION_DETAIL_ROUTE, entry.target.route()),
                (
                    strings::SESSION_DETAIL_STATE,
                    Some(strings::connection_state_label(entry.connection.state())),
                ),
            ],
        )
        .section(
            strings::SESSION_DETAILS_SECURITY,
            [
                (
                    strings::SESSION_DETAIL_SECURITY_TYPE,
                    Some(strings::rdp_security_label(entry.security()).to_owned()),
                ),
                (
                    strings::SESSION_DETAIL_CERTIFICATE_FINGERPRINT,
                    entry.certificate_fingerprint(),
                ),
            ],
        )
        .section(
            strings::SESSION_DETAILS_SESSION,
            [(
                strings::SESSION_DETAIL_DESKTOP_SIZE,
                entry
                    .desktop
                    .map(|(width, height, _)| strings::session_detail_size(width, height)),
            )],
        )
        .warnings(entry.warnings().into_iter().map(Cow::into_owned))
}

/// The one-line segment led by the keyboard cue (`keyboard`: whether the display holds the
/// keyboard, when it is shown); the warnings are the status bar pill and
/// the reason is in the tab body.
pub(super) fn segment_view(
    tab: TabId,
    entry: &Entry,
    keyboard: Option<bool>,
) -> Element<'_, Message> {
    let details = entry_details(entry);
    let mut segment =
        SessionSegment::new(details).on_details(Message::Bar(tab, BarAction::Details));
    if let Some(captured) = keyboard {
        segment = segment.lead(remote_display::cue::view(
            captured,
            Message::Bar(tab, BarAction::ToggleKeyboard),
        ));
    }
    segment.view()
}
