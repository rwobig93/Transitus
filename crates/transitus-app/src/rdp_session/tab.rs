//! The body of an RDP tab ([`RdpTab`], the [`Chrome`] of its remote display): the desktop once
//! the session drew it, the connecting view (with the connect clock) before that, and, when the
//! session is not connected, the failure panel with Retry, Edit credentials and `Details`
//! (the connecting view with Cancel while it reconnects), instead of a black display.
//!
//! The display stays in the widget tree until the session started, because its first size
//! report starts it (`RdpSessions::on_display`). `RdpSessions` writes what the tab shows into
//! the [`Snapshot`] it shares with the tab whenever it changes; the buttons reach it as
//! `Message::Tab` through the channel the tab holds.

use std::sync::{Arc, Mutex};
use std::time::Instant;

use iced::widget::row;
use iced::{Element, Task};
use tokio::sync::mpsc;
use transitus_core::model::RdpBarPosition;
use transitus_core::sync::MutexExt;
use transitus_rdp::RdpInput;

use super::channels::SharedBarrier;
use super::keys::RdpKeyStrokes;
use crate::dialogs::ModalKeys;
use crate::session::connect::{ConnectionState, DisconnectReason};
use crate::strings;
use crate::style;
use crate::vnc::input::{MAX_EVENTS, Refusal};
use crate::widgets::action_bar::{KeyCombo, TabBar};
use crate::widgets::connecting::{ConnectClock, ConnectingView};
use crate::widgets::failure_panel::{FailurePanel, FailureReport};
use crate::widgets::remote_display::RemoteDisplay;
use crate::widgets::ui::ButtonKind;
use crate::workspace::{self, Chrome, ChromeMessage, TabId};

/// The saved layout keeps the content's kind, so layouts saved before the tab had a chrome
/// restore the same way.
const KIND: &str = "remote-display";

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
    /// Stop connecting or reconnecting.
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
    /// The connect clock while connecting or reconnecting.
    pub clock: Option<ConnectClock>,
    /// The refused sign-in was the RD Gateway's, not the server's.
    pub gateway_refused: bool,
    /// The cause of a failed connect in plain words, when the error carried its I/O kind.
    pub io_sentence: Option<String>,
    /// Where input for the server goes while a session exists.
    pub input: Option<RdpInput>,
    /// What a paste holds back, which typed text queues behind.
    pub barrier: SharedBarrier,
}

impl Default for Snapshot {
    fn default() -> Self {
        Self {
            state: ConnectionState::Connecting,
            reason: None,
            reconnect: None,
            first_frame: false,
            awaiting_start: true,
            clock: None,
            gateway_refused: false,
            io_sentence: None,
            input: None,
            barrier: SharedBarrier::default(),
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
            Body::Connecting | Body::Reconnecting => &[TabAction::Cancel],
            Body::Display => &[],
        }
    }

    /// What the failure body reports: the reason, the server's last reason as its line (the
    /// connection's own text when there is none or the user disconnected), the whole error as
    /// the detail. `None` for the other bodies.
    pub fn failure(&self) -> Option<FailureReport> {
        let (Body::Failure, ConnectionState::Disconnected(reason)) = (self.body(), &self.state)
        else {
            return None;
        };
        let report = FailureReport::from(reason);
        // The I/O error's kind says what happened to the connect; the error stays as the detail.
        if let (DisconnectReason::ConnectFailed { attempts, .. }, Some(sentence)) =
            (reason, &self.io_sentence)
        {
            let line = match attempts {
                Some(attempts) => strings::connect_failed_after(attempts, Some(sentence)),
                None => sentence.clone(),
            };
            return Some(report.with_line(&line));
        }
        // A connect that gave up after several attempts leads with what it tried; the last
        // error is in the detail.
        let retried = matches!(
            reason,
            DisconnectReason::ConnectFailed {
                attempts: Some(_),
                ..
            }
        );
        Some(match self.reason.as_deref() {
            Some(line) if *reason != DisconnectReason::ClosedByUser && !retried => {
                report.with_short(strings::rdp_server_reason(line))
            }
            _ => report,
        })
    }

    /// The advice under the failure: check the credentials after a refused sign-in or a loss
    /// before the desktop showed.
    pub fn hint(&self) -> Option<&'static str> {
        match &self.state {
            ConnectionState::Disconnected(DisconnectReason::AuthFailed { .. })
                if self.gateway_refused =>
            {
                Some(strings::RDP_TAB_HINT_GATEWAY_CREDENTIALS)
            }
            ConnectionState::Disconnected(DisconnectReason::AuthFailed { .. }) => {
                Some(strings::RDP_TAB_HINT_CREDENTIALS)
            }
            ConnectionState::Disconnected(DisconnectReason::ConnectionLost { .. })
                if !self.first_frame =>
            {
                Some(strings::RDP_TAB_HINT_NO_DESKTOP)
            }
            _ => None,
        }
    }

    /// The text of the connecting and reconnecting bodies, heading first; empty for the
    /// display and the failure panel.
    pub fn lines(&self) -> Vec<String> {
        let last_reason = self.reason.as_deref().map(strings::rdp_server_reason);
        match (self.body(), &self.state) {
            (Body::Display | Body::Failure, _) => Vec::new(),
            (Body::Reconnecting, _) => {
                let mut lines = vec![strings::RDP_TAB_RECONNECTING.to_owned()];
                lines.extend(
                    self.reconnect
                        .map(|(attempt, max)| strings::rdp_reconnect_attempt(attempt, max)),
                );
                lines.extend(last_reason);
                lines
            }
            (Body::Connecting, state) => vec![strings::connection_state_label(state)],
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
    bar: TabBar,
    /// Whether the bar shows its chords: the resolved unit of the tab's session.
    action_bar: bool,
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
            bar: TabBar::collapsed(&KeyCombo::ALL),
            action_bar: true,
        }
    }

    pub fn with_action_bar(mut self, action_bar: bool) -> Self {
        self.action_bar = action_bar;
        self
    }

    pub fn set_action_bar(&mut self, action_bar: bool) {
        self.action_bar = action_bar;
    }

    /// Puts the action bar on `position`, its edge of the display.
    pub fn with_bar_position(mut self, position: RdpBarPosition) -> Self {
        self.bar.set_position(position);
        self
    }

    pub fn set_bar_position(&mut self, position: RdpBarPosition) {
        self.bar.set_position(position);
    }

    #[cfg(test)]
    pub fn bar_position(&self) -> RdpBarPosition {
        self.bar.position()
    }

    #[cfg(test)]
    pub fn action_bar(&self) -> bool {
        self.action_bar
    }

    /// The snapshot `RdpSessions` writes into.
    pub fn shared(&self) -> SharedSnapshot {
        Arc::clone(&self.snapshot)
    }

    pub fn snapshot(&self) -> Snapshot {
        self.snapshot.lock_recover().clone()
    }

    /// Why typed text and keys cannot go to the desktop now: only a connected session that shows
    /// the desktop takes them, so a tab that is connecting, asking a question or reconnecting is
    /// never typed into.
    pub fn refusal(&self) -> Option<Refusal> {
        let snapshot = self.snapshot();
        (!snapshot.sends_keys() || snapshot.input.is_none()).then_some(Refusal::NotConnected)
    }

    /// Types `strokes` into the desktop as if on its keyboard. Nothing is sent unless all of it
    /// can be.
    pub fn type_keys(&self, strokes: &RdpKeyStrokes) -> Result<(), Refusal> {
        if let Some(refusal) = self.refusal() {
            return Err(refusal);
        }
        let snapshot = self.snapshot();
        let input = snapshot.input.ok_or(Refusal::NotConnected)?;
        if strokes.events().len() > MAX_EVENTS {
            return Err(Refusal::QueueFull);
        }
        if strokes.events().is_empty() || snapshot.barrier.send(&input, strokes.events().to_vec()) {
            Ok(())
        } else {
            Err(Refusal::QueueFull)
        }
    }

    /// The body when it is not the display: the failure panel, else the connecting view.
    fn panel(&self, snapshot: &Snapshot) -> Element<'static, workspace::Message> {
        let id = self.display;
        let press =
            move |action: TabAction| workspace::Message::Chrome(ChromeMessage::new(id, action));
        let body = if let Some(report) = snapshot.failure() {
            let mut panel = FailurePanel::new(
                report.clone(),
                workspace::Message::FailureDetail(self.tab, report),
            )
            .hint(snapshot.hint());
            for action in snapshot.actions() {
                panel = panel.action(action.label(), action.id(), press(*action));
            }
            panel.view()
        } else {
            let mut lines = snapshot.lines().into_iter();
            let heading = lines.next().unwrap_or_default();
            let mut view = ConnectingView::new(heading, snapshot.clock.as_ref(), Instant::now());
            for line in lines {
                view = view.line(line);
            }
            let buttons = snapshot.actions().iter().map(|action| {
                Element::from(
                    ButtonKind::Primary
                        .button(action.label())
                        .id(action.id())
                        .on_press(press(*action)),
                )
            });
            view.controls(row(buttons).spacing(style::SPACE_SM)).view()
        };
        ModalKeys::new("rdp-tab").with_tab_traversal().wrap(body)
    }
}

impl Chrome for RdpTab {
    fn kind(&self) -> &str {
        KIND
    }

    fn view<'a>(&'a self, display: &'a RemoteDisplay) -> Element<'a, workspace::Message> {
        let snapshot = self.snapshot();
        if snapshot.body() == Body::Display {
            let chords = self.action_bar && snapshot.sends_keys();
            let display = display.view().map(workspace::Message::RemoteDisplay);
            return self.bar.over_tab(display, self.display, chords);
        }
        if self.bar.is_fullscreen() {
            // Exit full screen stays reachable over the panels too.
            return self
                .bar
                .over_tab(self.panel(&snapshot), self.display, false);
        }
        self.panel(&snapshot)
    }

    fn update(&mut self, message: &ChromeMessage) -> Task<workspace::Message> {
        let (action, task) = match self.bar.chrome_update(message, Instant::now()) {
            Some((combo, task)) => (combo.map(TabAction::Send), task),
            None => (message.payload::<TabAction>().copied(), Task::none()),
        };
        if let Some(action) = action {
            // The receiver lives as long as the RDP registry; a closed one has nobody to act.
            let _ = self.actions.send((self.tab, action));
        }
        task
    }

    fn sends_keys(&self) -> bool {
        self.snapshot().sends_keys()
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

    fn tab_with(snapshot: Snapshot) -> RdpTab {
        let (sender, _receiver) = mpsc::unbounded_channel();
        let tab = RdpTab::new(TabId::test(1), 1, sender);
        *tab.shared().lock().expect("snapshot") = snapshot;
        tab
    }

    fn connected_with(input: Option<RdpInput>) -> Snapshot {
        Snapshot {
            state: ConnectionState::Connected,
            first_frame: true,
            awaiting_start: false,
            input,
            ..Snapshot::default()
        }
    }

    #[test]
    fn only_a_connected_desktop_takes_typed_keys() {
        use crate::vnc::input::Refusal;
        use transitus_core::button_bar::Piece;

        let strokes = RdpKeyStrokes::from_pieces(&[Piece::Text("aB1!".into())]);
        let (input, mut probe) = RdpInput::detached();

        let waiting = tab_with(Snapshot {
            input: Some(input.clone()),
            ..Snapshot::default()
        });
        assert_eq!(waiting.type_keys(&strokes), Err(Refusal::NotConnected));
        let connecting = tab_with(Snapshot {
            awaiting_start: false,
            input: Some(input.clone()),
            ..Snapshot::default()
        });
        assert_eq!(connecting.type_keys(&strokes), Err(Refusal::NotConnected));
        let reconnecting = tab_with(Snapshot {
            state: ConnectionState::Reconnecting,
            ..connected_with(Some(input.clone()))
        });
        assert_eq!(reconnecting.type_keys(&strokes), Err(Refusal::NotConnected));
        let dropped = tab_with(Snapshot {
            state: ConnectionState::Disconnected(DisconnectReason::ClosedByUser),
            ..connected_with(Some(input.clone()))
        });
        assert_eq!(dropped.type_keys(&strokes), Err(Refusal::NotConnected));
        let no_session = tab_with(connected_with(None));
        assert_eq!(no_session.type_keys(&strokes), Err(Refusal::NotConnected));
        assert!(probe.sent().is_empty(), "a refused send reaches nothing");

        let ready = tab_with(connected_with(Some(input)));
        assert_eq!(ready.refusal(), None);
        assert_eq!(ready.type_keys(&strokes), Ok(()));
        assert_eq!(probe.sent(), [strokes.events().to_vec()]);
    }

    #[test]
    fn typed_text_waits_behind_a_paste_hold_and_goes_out_after_it_in_order() {
        use transitus_core::button_bar::Piece;
        use transitus_display::{KeyEvent, RemoteInputEvent, Scancode};

        let key = |scancode, text, pressed| {
            RemoteInputEvent::Key(KeyEvent {
                scancode: Some(scancode),
                text,
                altgraph: false,
                pressed,
            })
        };
        let (input, mut probe) = RdpInput::detached();
        let barrier = SharedBarrier::default();
        let tab = tab_with(Snapshot {
            barrier: barrier.clone(),
            ..connected_with(Some(input))
        });
        let paste_key = key(Scancode::new(0x2F), Some('v'), true);
        let admitted = barrier.barrier().admit(
            vec![key(Scancode::CONTROL_LEFT, None, true), paste_key],
            true,
        );
        let hold = admitted.hold.expect("a paste chord holds input");

        let strokes = RdpKeyStrokes::from_pieces(&[Piece::Text("x".into())]);
        assert_eq!(tab.type_keys(&strokes), Ok(()));
        assert!(
            probe.sent().is_empty(),
            "typed text does not overtake the paste"
        );

        let mut paste = barrier.barrier();
        paste.offered();
        assert!(paste.read(hold).is_empty(), "the offer is still pending");
        let released = paste.answered();
        drop(paste);
        let mut expected = vec![paste_key];
        expected.extend(strokes.events().iter().cloned());
        assert_eq!(released, expected, "the paste first, then the text");

        assert_eq!(tab.type_keys(&strokes), Ok(()));
        assert_eq!(
            probe.sent(),
            [strokes.events().to_vec()],
            "nothing is held any more"
        );
    }

    #[test]
    fn text_over_the_limit_is_refused_whole() {
        use crate::vnc::input::{MAX_EVENTS, Refusal};
        use transitus_core::button_bar::Piece;

        let (input, mut probe) = RdpInput::detached();
        let tab = tab_with(connected_with(Some(input)));
        let long = "x".repeat(MAX_EVENTS / 2 + 1);
        let strokes = RdpKeyStrokes::from_pieces(&[Piece::Text(long.into())]);
        assert!(strokes.events().len() > MAX_EVENTS);
        assert_eq!(tab.type_keys(&strokes), Err(Refusal::QueueFull));
        assert!(probe.sent().is_empty(), "nothing of it was typed");

        let fits = "x".repeat(MAX_EVENTS / 2);
        let strokes = RdpKeyStrokes::from_pieces(&[Piece::Text(fits.into())]);
        assert_eq!(tab.type_keys(&strokes), Ok(()));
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
        let report = snapshot.failure().expect("a failure");
        assert_eq!(report.reason.heading(), strings::RDP_TAB_SIGN_IN_FAILED);
        assert_eq!(
            report.short,
            strings::rdp_server_reason("authentication failed: denied")
        );
        assert_eq!(report.detail, "authentication failed: denied");
        assert_eq!(snapshot.hint(), Some(strings::RDP_TAB_HINT_CREDENTIALS));
        assert!(snapshot.lines().is_empty(), "the panel is the failure's");
    }

    #[test]
    fn a_connect_that_timed_out_says_so_and_the_failure_panel_offers_its_actions() {
        use iced::keyboard::key::Named;

        use crate::dialogs::keys::harness::Ui;
        use crate::widgets::failure_panel::{FailureReason, SHOW_DETAIL_ID, probe};

        let timed_out = "connecting timed out after 30 s";
        let snapshot = Snapshot {
            reason: Some(timed_out.into()),
            ..disconnected(DisconnectReason::connect_failed(
                Some(timed_out.into()),
                None,
            ))
        };
        let report = snapshot.failure().expect("a failure");
        assert_eq!(report.reason, FailureReason::TimedOut);

        let (actions, _rx) = mpsc::unbounded_channel();
        let tab = RdpTab::new(TabId::test(1), 7, actions);
        *tab.shared().lock().unwrap() = snapshot;
        let display = RemoteDisplay::blank();
        assert_eq!(
            probe::reports(tab.view(&display)),
            std::slice::from_ref(&report)
        );

        let mut ui = Ui::new(tab.view(&display));
        ui.focus(RETRY_ID);
        let pressed = ui.tap(Named::Enter);
        assert!(
            matches!(&pressed[..], [workspace::Message::Chrome(message)]
                if message.payload::<TabAction>() == Some(&TabAction::Retry)),
            "{pressed:?}"
        );
        ui.focus(SHOW_DETAIL_ID);
        let pressed = ui.tap(Named::Enter);
        assert!(
            matches!(&pressed[..], [workspace::Message::FailureDetail(tab, shown)]
                if *tab == TabId::test(1) && *shown == report),
            "{pressed:?}"
        );
    }

    #[test]
    fn connecting_shows_the_connect_clock() {
        use crate::widgets::connecting::probe;

        let start = Instant::now();
        let snapshot = Snapshot {
            awaiting_start: false,
            clock: Some(ConnectClock::start(
                start,
                Some(transitus_rdp::RDP_CONNECT_TIMEOUT),
            )),
            ..Snapshot::default()
        };
        let (actions, _rx) = mpsc::unbounded_channel();
        let tab = RdpTab::new(TabId::test(1), 7, actions);
        *tab.shared().lock().unwrap() = snapshot;
        let shown = probe::connecting(tab.view(&RemoteDisplay::blank()));
        assert_eq!(shown.len(), 1);
        let elapsed = shown[0].elapsed.as_deref().expect("a clock");
        assert!(elapsed.ends_with(" / 30s"), "{elapsed}");
    }

    #[test]
    fn a_loss_before_the_desktop_points_at_the_credentials_and_a_user_disconnect_says_so() {
        let lost = disconnected(DisconnectReason::ConnectionLost { detail: None });
        assert_eq!(lost.hint(), Some(strings::RDP_TAB_HINT_NO_DESKTOP));
        let drawn = Snapshot {
            first_frame: true,
            ..lost
        };
        assert_eq!(drawn.hint(), None);

        let by_user = Snapshot {
            reason: Some("connection lost: link down".into()),
            ..disconnected(DisconnectReason::ClosedByUser)
        };
        assert_eq!(
            by_user.failure().expect("a failure").short,
            strings::failure_generic(crate::widgets::failure_panel::FailureReason::Closed),
            "not the reason of an earlier drop"
        );
    }
}

#[cfg(test)]
mod action_bar_tests {
    use super::*;
    use crate::widgets::action_bar::{Action, ExitFullscreen, FullscreenChange};
    use crate::widgets::annotated::probe::collect;
    use crate::widgets::named_button::ControlName;

    type BarMessage = crate::widgets::action_bar::Message<ExitFullscreen>;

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

        let pressed = BarMessage::Pressed(Action::Send(KeyCombo::CtrlAltDel));
        let _ = chrome.update(&ChromeMessage::new(display.id(), pressed));
        assert_eq!(
            receiver.try_recv().ok(),
            Some((tab, TabAction::Send(KeyCombo::CtrlAltDel)))
        );
        let hovered = BarMessage::Hovered(true);
        let _ = chrome.update(&ChromeMessage::new(display.id(), hovered));
        assert!(receiver.try_recv().is_err(), "hovering sends nothing");
    }

    #[test]
    fn a_tabs_own_flag_decides_its_bar() {
        let connected = Snapshot {
            state: ConnectionState::Connected,
            first_frame: true,
            awaiting_start: false,
            ..Snapshot::default()
        };
        let tab_with = |action_bar: bool| {
            let (sender, _receiver) = mpsc::unbounded_channel();
            let display = RemoteDisplay::blank();
            let chrome =
                RdpTab::new(TabId::test(1), display.id(), sender).with_action_bar(action_bar);
            *chrome.shared().lock().expect("snapshot") = connected.clone();
            (chrome, display)
        };
        let (hidden, hidden_display) = tab_with(false);
        let (shown, shown_display) = tab_with(true);

        assert!(!bar_shown(&hidden, &hidden_display));
        assert!(bar_shown(&shown, &shown_display));

        let mut changed = hidden;
        changed.set_action_bar(true);
        assert!(
            bar_shown(&changed, &hidden_display),
            "a profile change shows it"
        );
    }

    fn labels(chrome: &RdpTab, display: &RemoteDisplay) -> Vec<String> {
        collect::<ControlName, workspace::Message>(chrome.view(display))
            .into_iter()
            .map(|name| name.name)
            .collect()
    }

    #[test]
    fn in_full_screen_the_bar_opens_with_exit_first_and_stays_over_the_panels() {
        let (sender, mut receiver) = mpsc::unbounded_channel();
        let display = RemoteDisplay::blank();
        let mut chrome = RdpTab::new(TabId::test(1), display.id(), sender);
        let connected = Snapshot {
            state: ConnectionState::Connected,
            first_frame: true,
            awaiting_start: false,
            ..Snapshot::default()
        };
        *chrome.shared().lock().expect("snapshot") = connected.clone();
        let change = |change| ChromeMessage::new(display.id(), change);

        let _ = chrome.update(&change(FullscreenChange::Entered));
        let shown = labels(&chrome, &display);
        assert_eq!(
            shown.first().map(String::as_str),
            Some(strings::ACTION_BAR_EXIT_FULLSCREEN),
            "{shown:?}"
        );
        assert!(shown.iter().any(|name| name == "Ctrl+Alt+Del"), "{shown:?}");

        *chrome.shared().lock().expect("snapshot") = Snapshot {
            state: ConnectionState::Reconnecting,
            ..connected
        };
        let shown = labels(&chrome, &display);
        assert!(
            shown
                .iter()
                .any(|name| name == strings::ACTION_BAR_EXIT_FULLSCREEN),
            "{shown:?}"
        );
        assert!(
            !shown.iter().any(|name| name == "Ctrl+Alt+Del"),
            "{shown:?}"
        );

        let exit = BarMessage::Pressed(Action::Lead(ExitFullscreen));
        let _ = chrome.update(&ChromeMessage::new(display.id(), exit));
        assert!(
            receiver.try_recv().is_err(),
            "Exit is the window's, not the session's"
        );

        let _ = chrome.update(&change(FullscreenChange::Left));
        assert!(
            !labels(&chrome, &display)
                .iter()
                .any(|name| name == strings::ACTION_BAR_EXIT_FULLSCREEN),
            "back to the panel alone"
        );
    }
}
