//! The body of an RDP tab ([`RdpTab`], the [`Chrome`] of its remote display): the desktop once
//! the session drew it, the connection state before that, and, when the session is not
//! connected, why, with Retry and Edit credentials (Cancel while it reconnects), instead of a
//! black display.
//!
//! The display stays in the widget tree until the session started, because its first size
//! report starts it (`RdpSessions::on_display`). `RdpSessions` writes what the tab shows into
//! the [`Snapshot`] it shares with the tab whenever it changes; the buttons reach it as
//! `Message::Tab` through the channel the tab holds.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;

use iced::widget::{column, container, row, text};
use iced::{Alignment, Element, Length, Task};
use tokio::sync::mpsc;

use crate::dialogs::ModalKeys;
use crate::session::connect::{ConnectionState, DisconnectReason};
use crate::session::status_bar::clean_remote_text;
use crate::strings;
use crate::style;
use crate::widgets::action_bar::{self, ActionBar, ActionBarSetting, KeyCombo};
use crate::widgets::key_button::key_button;
use crate::widgets::remote_display::RemoteDisplay;
use crate::workspace::{self, Chrome, ChromeMessage, TabId};

/// The saved layout keeps the content's kind, so layouts saved before the tab had a chrome
/// restore the same way.
const KIND: &str = "remote-display";

/// Longest reason shown, in characters.
const MAX_REASON: usize = 300;

/// The Retry button (focused first with Tab).
pub const RETRY_ID: &str = "rdp-tab-retry";
pub const EDIT_CREDENTIALS_ID: &str = "rdp-tab-edit-credentials";
pub const CANCEL_ID: &str = "rdp-tab-cancel";
/// A chord of the action bar; never a button of the body.
pub const SEND_ID: &str = "rdp-tab-send";

/// A button of the tab body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TabAction {
    /// Connect again with the remembered user name (the password is asked for again after a
    /// refused sign-in).
    Retry,
    /// Connect again, always asking for the password.
    EditCredentials,
    /// Stop reconnecting.
    Cancel,
    /// A chord of the action bar, for the connected session.
    Send(KeyCombo),
}

impl TabAction {
    fn label(self) -> &'static str {
        match self {
            Self::Retry => strings::RDP_TAB_RETRY,
            Self::EditCredentials => strings::RDP_TAB_EDIT_CREDENTIALS,
            Self::Cancel => strings::RDP_TAB_CANCEL,
            Self::Send(combo) => strings::key_combo_label(combo),
        }
    }

    fn id(self) -> &'static str {
        match self {
            Self::Retry => RETRY_ID,
            Self::EditCredentials => EDIT_CREDENTIALS_ID,
            Self::Cancel => CANCEL_ID,
            Self::Send(_) => SEND_ID,
        }
    }
}

/// What the tab body shows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Body {
    /// The remote desktop (also while the session waits for the display's first size report).
    Display,
    /// The connection state, until the desktop is drawn.
    Connecting,
    /// The reconnect attempt, with Cancel.
    Reconnecting,
    /// Why the session is not connected, with Retry and Edit credentials.
    Failure,
}

/// The state of an RDP tab that its body shows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Snapshot {
    pub state: ConnectionState,
    /// The latest reason the server or the connection gave, already cleaned.
    pub reason: Option<String>,
    pub reconnect: Option<(u32, u32)>,
    /// The session drew the desktop at least once.
    pub first_frame: bool,
    /// The session waits for the display's first size report to start.
    pub awaiting_start: bool,
}

impl Default for Snapshot {
    fn default() -> Self {
        Self {
            state: ConnectionState::Connecting,
            reason: None,
            reconnect: None,
            first_frame: false,
            awaiting_start: true,
        }
    }
}

impl Snapshot {
    pub fn body(&self) -> Body {
        match self.state {
            _ if self.awaiting_start => Body::Display,
            ConnectionState::Disconnected(_) => Body::Failure,
            ConnectionState::Reconnecting => Body::Reconnecting,
            ConnectionState::Connected if self.first_frame => Body::Display,
            ConnectionState::Connecting | ConnectionState::Connected => Body::Connecting,
        }
    }

    /// Whether the body shows the desktop of a connected session, which the action bar sends
    /// chords to.
    pub fn sends_keys(&self) -> bool {
        self.body() == Body::Display
            && !self.awaiting_start
            && self.state == ConnectionState::Connected
    }

    /// The buttons the body offers.
    pub fn actions(&self) -> &'static [TabAction] {
        match self.body() {
            Body::Failure => &[TabAction::Retry, TabAction::EditCredentials],
            Body::Reconnecting => &[TabAction::Cancel],
            Body::Display | Body::Connecting => &[],
        }
    }

    /// The text of the body, heading first; empty for the display.
    pub fn lines(&self) -> Vec<String> {
        let last_reason = self.reason.as_deref().map(strings::rdp_server_reason);
        match (self.body(), &self.state) {
            (Body::Display, _) => Vec::new(),
            (Body::Failure, ConnectionState::Disconnected(reason)) => {
                let auth_failed = matches!(reason, DisconnectReason::AuthFailed { .. });
                let heading = if auth_failed {
                    strings::RDP_TAB_SIGN_IN_FAILED
                } else {
                    strings::RDP_TAB_DISCONNECTED
                };
                let detail = match last_reason {
                    Some(line) if *reason != DisconnectReason::ClosedByUser => line,
                    _ => clean_remote_text(&reason.text(), MAX_REASON),
                };
                let mut lines = vec![heading.to_owned(), detail];
                if auth_failed {
                    lines.push(strings::RDP_TAB_HINT_CREDENTIALS.to_owned());
                } else if matches!(reason, DisconnectReason::ConnectionLost { .. })
                    && !self.first_frame
                {
                    lines.push(strings::RDP_TAB_HINT_NO_DESKTOP.to_owned());
                }
                lines
            }
            (Body::Reconnecting, _) => {
                let mut lines = vec![strings::RDP_TAB_RECONNECTING.to_owned()];
                lines.extend(
                    self.reconnect
                        .map(|(attempt, max)| strings::rdp_reconnect_attempt(attempt, max)),
                );
                lines.extend(last_reason);
                lines
            }
            (Body::Connecting | Body::Failure, state) => {
                vec![strings::connection_state_label(state)]
            }
        }
    }
}

/// What `RdpSessions` and the tab share.
pub type SharedSnapshot = Arc<Mutex<Snapshot>>;

/// The chrome of an RDP tab. See the module docs.
pub struct RdpTab {
    tab: TabId,
    /// The id of the tab's display, which its messages are routed by.
    display: u64,
    snapshot: SharedSnapshot,
    actions: mpsc::UnboundedSender<(TabId, TabAction)>,
    bar: ActionBar,
}

impl RdpTab {
    pub fn new(
        tab: TabId,
        display: u64,
        actions: mpsc::UnboundedSender<(TabId, TabAction)>,
    ) -> Self {
        Self {
            tab,
            display,
            snapshot: SharedSnapshot::default(),
            actions,
            bar: ActionBar::collapsed(&KeyCombo::ALL),
        }
    }

    /// The snapshot `RdpSessions` writes into.
    pub fn shared(&self) -> SharedSnapshot {
        Arc::clone(&self.snapshot)
    }

    pub fn snapshot(&self) -> Snapshot {
        self.snapshot
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn panel(snapshot: &Snapshot) -> Element<'static, TabAction> {
        let mut lines = snapshot.lines().into_iter();
        let mut panel = column![text(lines.next().unwrap_or_default()).size(16)]
            .spacing(8)
            .max_width(640)
            .align_x(Alignment::Center);
        for line in lines {
            panel = panel.push(text(line).style(crate::theme::secondary_text));
        }
        let actions = snapshot.actions();
        if !actions.is_empty() {
            let buttons = actions.iter().enumerate().map(|(index, action)| {
                let control = key_button(text(action.label()))
                    .id(action.id())
                    .on_press(*action);
                let control = if index == 0 {
                    control.style(style::button_primary)
                } else {
                    control.style(style::button_secondary)
                };
                Element::from(control)
            });
            panel = panel.push(row(buttons).spacing(8));
        }
        let panel = container(panel).center(Length::Fill);
        ModalKeys::new("rdp-tab")
            .with_tab_traversal()
            .wrap(panel.into())
    }
}

impl Chrome for RdpTab {
    fn kind(&self) -> &str {
        KIND
    }

    fn view<'a>(&'a self, display: &'a RemoteDisplay) -> Element<'a, workspace::Message> {
        let snapshot = self.snapshot();
        let id = self.display;
        if snapshot.body() == Body::Display {
            let shown = ActionBarSetting::shown() && snapshot.sends_keys();
            let display = display.view().map(workspace::Message::RemoteDisplay);
            return self.bar.over(display, shown, move |message| {
                workspace::Message::Chrome(ChromeMessage::new(id, message))
            });
        }
        Self::panel(&snapshot)
            .map(move |action| workspace::Message::Chrome(ChromeMessage::new(id, action)))
    }

    fn update(&mut self, message: &ChromeMessage) -> Task<workspace::Message> {
        let mut action = message.payload::<TabAction>().copied();
        let mut timer = Task::none();
        if let Some(message) = message.payload::<action_bar::Message>() {
            let (pressed, task) = self.bar.update(*message, Instant::now());
            if let Some(action_bar::Action::Send(combo)) = pressed {
                action = Some(TabAction::Send(combo));
            }
            let id = self.display;
            timer = task
                .map(move |message| workspace::Message::Chrome(ChromeMessage::new(id, message)));
        }
        if let Some(action) = action {
            // The receiver lives as long as the RDP registry; a closed one has nobody to act.
            let _ = self.actions.send((self.tab, action));
        }
        timer
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::workspace::Content;

    #[test]
    fn the_tab_keeps_the_kind_of_its_content() {
        let content = Content::RemoteDisplay(Box::new(RemoteDisplay::blank()));
        assert_eq!(KIND, content.kind());
    }

    fn disconnected(reason: DisconnectReason) -> Snapshot {
        Snapshot {
            state: ConnectionState::Disconnected(reason),
            awaiting_start: false,
            ..Snapshot::default()
        }
    }

    #[test]
    fn the_display_shows_until_the_start_and_again_once_drawn() {
        let mut snapshot = Snapshot::default();
        assert_eq!(
            snapshot.body(),
            Body::Display,
            "waiting for the size report"
        );
        snapshot.awaiting_start = false;
        assert_eq!(snapshot.body(), Body::Connecting);
        snapshot.state = ConnectionState::Connected;
        assert_eq!(snapshot.body(), Body::Connecting, "nothing drawn yet");
        snapshot.first_frame = true;
        assert_eq!(snapshot.body(), Body::Display);
        assert!(snapshot.actions().is_empty());
        snapshot.state = ConnectionState::Reconnecting;
        assert_eq!(snapshot.body(), Body::Reconnecting);
        assert_eq!(snapshot.actions(), [TabAction::Cancel]);
    }

    #[test]
    fn a_refused_sign_in_explains_itself_and_offers_retry_and_edit_credentials() {
        let snapshot = Snapshot {
            reason: Some("authentication failed: denied".into()),
            ..disconnected(DisconnectReason::AuthFailed {
                detail: Some("authentication failed: denied".into()),
            })
        };
        assert_eq!(snapshot.body(), Body::Failure);
        assert_eq!(
            snapshot.actions(),
            [TabAction::Retry, TabAction::EditCredentials]
        );
        assert_eq!(
            snapshot.lines(),
            [
                strings::RDP_TAB_SIGN_IN_FAILED.to_owned(),
                strings::rdp_server_reason("authentication failed: denied"),
                strings::RDP_TAB_HINT_CREDENTIALS.to_owned(),
            ]
        );
    }

    #[test]
    fn a_loss_before_the_desktop_points_at_the_credentials_and_a_user_disconnect_says_so() {
        let lost = disconnected(DisconnectReason::ConnectionLost { detail: None });
        assert!(
            lost.lines()
                .contains(&strings::RDP_TAB_HINT_NO_DESKTOP.to_owned())
        );
        let drawn = Snapshot {
            first_frame: true,
            ..lost
        };
        assert!(
            !drawn
                .lines()
                .contains(&strings::RDP_TAB_HINT_NO_DESKTOP.to_owned())
        );

        let by_user = Snapshot {
            reason: Some("connection lost: link down".into()),
            ..disconnected(DisconnectReason::ClosedByUser)
        };
        assert_eq!(
            by_user.lines()[1],
            DisconnectReason::ClosedByUser.text(),
            "not the reason of an earlier drop"
        );
    }
}

#[cfg(test)]
mod action_bar_tests {
    use super::*;
    use crate::widgets::annotated::probe::collect;
    use crate::widgets::named_button::ControlName;

    fn bar_shown(chrome: &RdpTab, display: &RemoteDisplay) -> bool {
        collect::<ControlName, workspace::Message>(chrome.view(display))
            .iter()
            .any(|name| name.name == strings::ACTION_BAR_NAME)
    }

    #[test]
    fn the_bar_is_over_a_connected_desktop_only_and_its_chords_go_to_the_registry() {
        let (sender, mut receiver) = mpsc::unbounded_channel();
        let display = RemoteDisplay::blank();
        let tab = TabId::test(1);
        let mut chrome = RdpTab::new(tab, display.id(), sender);
        assert!(!chrome.snapshot().sends_keys());
        assert!(
            !bar_shown(&chrome, &display),
            "waiting for the first size report"
        );

        let connected = Snapshot {
            state: ConnectionState::Connected,
            first_frame: true,
            awaiting_start: false,
            ..Snapshot::default()
        };
        *chrome.shared().lock().expect("snapshot") = connected.clone();
        assert!(chrome.snapshot().sends_keys());
        assert!(bar_shown(&chrome, &display));
        *chrome.shared().lock().expect("snapshot") = Snapshot {
            state: ConnectionState::Reconnecting,
            ..connected
        };
        assert!(
            !chrome.snapshot().sends_keys(),
            "the body is the reconnect panel"
        );

        let pressed: action_bar::Message =
            action_bar::Message::Pressed(action_bar::Action::Send(KeyCombo::CtrlAltDel));
        let _ = chrome.update(&ChromeMessage::new(display.id(), pressed));
        assert_eq!(
            receiver.try_recv().ok(),
            Some((tab, TabAction::Send(KeyCombo::CtrlAltDel)))
        );
        let hovered: action_bar::Message = action_bar::Message::Hovered(true);
        let _ = chrome.update(&ChromeMessage::new(display.id(), hovered));
        assert!(receiver.try_recv().is_err(), "hovering sends nothing");
    }
}
