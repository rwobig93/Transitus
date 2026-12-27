//! What an RDP tab does with its messages: the session's events, the dialogs' answers, the
//! clipboard and WebAuthn traffic, the status bar and tab body buttons, and what the windows'
//! workspaces report (display input and size, closed tabs, restored layouts).

use iced::{Task, window};
use transitus_core::model::CredentialRef;
use transitus_core::settings::{EffectiveSettings, LockedFields, ProxyMode};
use transitus_proto::attempts::Retrying;
use transitus_proto::transport::{TransportEvent, TransportState};
use transitus_rdp::{ConnectionInfo, RdpEvent, RdpFailure};

use super::gateway::GatewayAccount;
use super::monitor_picker::MonitorPicker;
use super::prompt::{self, AccountRequest, Outcome};
use super::vault_read::{Reading, VaultPasswords};
use super::webauthn::{TouchAsk, WebAuthnAsk};
use super::{
    DirectConnect, Effects, Entry, Message, RETRY_REASON_CHARS, RdpKey, RdpSessions, VaultRead,
    admits_server_copy, display, focus_input, for_each_display, holds_keyboard, is_shown,
};
use crate::panels::session_tree::{QuickConnect, QuickProtocol};
use crate::session::connect::{ConnectError, ConnectionState, DisconnectReason};
use crate::session::status_bar::{BarAction, clean_remote_text};
use crate::strings;
use crate::widgets::remote_display;
use crate::window_modes::WindowModes;
use crate::workspace::{self, TabId};

impl RdpSessions {
    pub fn update(&mut self, message: Message, windows: &mut WindowModes) -> Effects {
        match message {
            Message::Event {
                tab,
                generation,
                event,
            } => {
                // A session that gave up on its certificate question (timeout) takes the
                // dialog down with it.
                self.prompts.prune();
                let effects = self.on_event(tab, generation, event, windows);
                // A ceremony that ended takes its questions down with it.
                self.prompts.prune();
                effects
            }
            Message::Ended { tab, generation } => self.on_ended(tab, generation, windows),
            Message::StartDue { tab, generation } => {
                // A tab that is not shown reports no size, so it would connect at the default
                // one; it waits for the size of its first showing (`on_display`).
                if self.current(tab, generation).is_some() && is_shown(windows, tab) {
                    return self.start(tab, windows);
                }
                Effects::none()
            }
            Message::Trust(ask) => {
                self.prompts.ask_trust(ask);
                Effects::task(focus_input())
            }
            Message::WebAuthn(ask) => self.on_webauthn(ask),
            Message::Connect(direct) => self.on_direct_connect(*direct, windows),
            Message::VaultRead(read) => self.on_vault_read(*read, windows),
            Message::Prompt(message) => self.on_prompt(message, windows),
            Message::Bar(tab, BarAction::Disconnect) => {
                self.disconnect(tab);
                Effects::none()
            }
            Message::Bar(tab, BarAction::Reconnect) => self.reconnect(tab),
            Message::Bar(_, BarAction::Sftp | BarAction::SetKeyboard(_)) => Effects::none(),
            Message::Tab(tab, action) => self.on_tab_action(tab, action),
            Message::ClipboardReceived {
                tab,
                generation,
                result,
            } => match self.current(tab, generation) {
                Some(entry) => Effects::task(entry.channels.received(
                    entry.session.as_ref(),
                    tab,
                    generation,
                    result,
                )),
                None => Effects::none(),
            },
            Message::LocalClipboard {
                tab,
                generation,
                text,
                paste,
            } => self.on_local_clipboard(tab, generation, text, paste),
            Message::ClipboardSent {
                tab,
                generation,
                result,
            } => {
                if let Err(err) = result {
                    tracing::debug!(error = %strings::rdp_clipboard_failed(&err), "RDP clipboard");
                }
                if let Some(entry) = self.current(tab, generation) {
                    entry.channels.answered(entry.session.as_ref());
                }
                Effects::none()
            }
            Message::PasteDue {
                tab,
                generation,
                hold,
            } => {
                if let Some(entry) = self.current(tab, generation) {
                    entry.channels.expired(entry.session.as_ref(), hold);
                }
                Effects::none()
            }
        }
    }

    /// The event stream of `tab`'s session number `generation` ended: its thread finished.
    fn on_ended(&mut self, tab: TabId, generation: u64, windows: &mut WindowModes) -> Effects {
        self.prompts.prune();
        let Some(entry) = self.current(tab, generation) else {
            return Effects::none();
        };
        entry.connection.pump_ended();
        entry.session = None;
        entry
            .resume
            .session_ended(entry.auth_failed || entry.gateway_refused);
        entry.channels.release(None);
        entry.webauthn.finished();
        entry.sync_chrome(tab);
        self.prompts.end_webauthn(tab);
        Effects::new(Task::none(), self.close_monitor_windows(tab, windows))
    }

    /// A connect that needs no account dialog goes on.
    fn on_direct_connect(&mut self, direct: DirectConnect, windows: &mut WindowModes) -> Effects {
        let DirectConnect {
            request,
            username,
            monitors,
            resume,
        } = direct;
        // Gone since (the user disconnected): the vault or the dialog answers instead.
        let password = request
            .tab
            .filter(|_| resume)
            .and_then(|tab| self.entries.get(&tab))
            .and_then(|entry| entry.resume.password());
        self.open(request, username, password, None, monitors, windows)
    }

    /// A connect whose linked vault credentials were fetched goes on with them.
    fn on_vault_read(&mut self, read: VaultRead, windows: &mut WindowModes) -> Effects {
        let VaultRead {
            target,
            tab,
            retype,
            card_sign_in,
            passwords,
        } = read;
        // The tab was closed while its credentials were fetched.
        if tab.is_some_and(|tab| display(windows, tab).is_none()) {
            return Effects::none();
        }
        self.ask_with(target, tab, retype, card_sign_in, passwords)
    }

    /// The dialogs answered.
    fn on_prompt(&mut self, message: prompt::Message, windows: &mut WindowModes) -> Effects {
        match self.prompts.update(message) {
            Outcome::Connect {
                request,
                username,
                password,
                gateway,
                monitors,
            } => {
                if request.target.one_time.is_none() {
                    self.remember_monitors(&request.target.key, monitors.choice());
                }
                let monitors = monitors.setup();
                self.open(*request, username, password, gateway, monitors, windows)
            }
            Outcome::Saved {
                request,
                credential,
                gateway,
                monitors,
            } => self.connect_chosen(*request, credential, gateway, *monitors, windows),
            Outcome::Cancelled { request } => {
                self.show_cancelled(*request, windows);
                if self.prompts.is_empty() {
                    Effects::none()
                } else {
                    Effects::task(focus_input())
                }
            }
            Outcome::Focus => Effects::task(focus_input()),
            Outcome::Copy(text) => Effects::task(iced::clipboard::write(text)),
            Outcome::None => Effects::none(),
        }
    }

    /// Connects with the saved `credential` chosen in the account dialog `request` came from: its
    /// password and user name answer the dialog. A credential that is not a password, or has no
    /// user name to sign in as, ends in a notice; a linked one is fetched off the UI thread first.
    fn connect_chosen(
        &mut self,
        request: AccountRequest,
        credential: CredentialRef,
        gateway: Option<GatewayAccount>,
        monitors: MonitorPicker,
        windows: &mut WindowModes,
    ) -> Effects {
        let Reading::Ready(passwords) = VaultPasswords::start(&self.vault, Some(credential), None)
        else {
            let mut target = request.target;
            target.credential = Some(credential);
            target.inherited_login = None;
            return self.ask_account(Ok(target), request.tab, false);
        };
        let username = passwords
            .server_username()
            .or_else(|| request.target.key.quick_username().map(str::to_owned));
        let notice = match (&username, passwords.server_not_a_password()) {
            (_, true) => strings::RDP_CREDENTIAL_NOT_PASSWORD,
            (None, false) => strings::RDP_CREDENTIAL_NO_USERNAME,
            (Some(_), false) if passwords.server_password().is_none() => {
                strings::RDP_CREDENTIAL_UNREADABLE
            }
            (Some(_), false) => "",
        };
        let (Some(username), true) = (username, notice.is_empty()) else {
            self.prompts.notice(notice.to_owned());
            return Effects::task(focus_input());
        };
        let password = passwords.server_password();
        if request.target.one_time.is_none() {
            self.remember_monitors(&request.target.key, monitors.choice());
        }
        let request = AccountRequest {
            passwords,
            ..request
        };
        self.open(
            request,
            username,
            password,
            gateway,
            monitors.setup(),
            windows,
        )
    }

    /// The local clipboard was read: offer it to `tab`'s session number `generation`.
    fn on_local_clipboard(
        &mut self,
        tab: TabId,
        generation: u64,
        text: Option<String>,
        paste: Option<u64>,
    ) -> Effects {
        match self.current(tab, generation) {
            Some(Entry {
                session: Some(session),
                channels,
                ..
            }) => Effects::task(channels.local(session, text, paste).map(move |result| {
                Message::ClipboardSent {
                    tab,
                    generation,
                    result,
                }
            })),
            _ => Effects::none(),
        }
    }

    /// A question or report of a tab's WebAuthn ceremony.
    fn on_webauthn(&mut self, ask: WebAuthnAsk) -> Effects {
        match ask {
            WebAuthnAsk::Allow(ask) => {
                if !self.entries.contains_key(&ask.tab) {
                    ask.reply.send(false);
                    return Effects::none();
                }
                self.prompts.ask_webauthn(ask);
                return Effects::task(focus_input());
            }
            WebAuthnAsk::Pin(ask) => {
                if !self.entries.contains_key(&ask.tab) {
                    ask.reply.send(None);
                    return Effects::none();
                }
                self.prompts.ask_webauthn_pin(ask);
                return Effects::task(focus_input());
            }
            WebAuthnAsk::Touch {
                tab,
                generation,
                rp_id,
                deadline,
                cancel,
            } => {
                let Some(entry) = self.current(tab, generation) else {
                    return Effects::none();
                };
                entry.webauthn.touch(&rp_id);
                entry.sync_chrome(tab);
                self.prompts.ask_webauthn_touch(TouchAsk {
                    tab,
                    rp_id,
                    deadline,
                    cancel,
                });
                return Effects::task(focus_input());
            }
            WebAuthnAsk::Done { tab, generation } => {
                if let Some(entry) = self.current(tab, generation) {
                    entry.webauthn.finished();
                    entry.sync_chrome(tab);
                }
                self.prompts.end_webauthn_pin(tab);
                self.prompts.end_webauthn_touch(tab);
            }
            WebAuthnAsk::Refused {
                tab,
                generation,
                rp_id,
            } => {
                if let Some(entry) = self.current(tab, generation)
                    && entry.webauthn.refused(&rp_id)
                {
                    entry.sync_chrome(tab);
                }
            }
        }
        Effects::none()
    }

    fn on_event(
        &mut self,
        tab: TabId,
        generation: u64,
        event: RdpEvent,
        windows: &mut WindowModes,
    ) -> Effects {
        let Some(entry) = self.current(tab, generation) else {
            return Effects::none();
        };
        let group = entry.group;
        match event {
            RdpEvent::State(state) => {
                // An ended session takes its monitor windows with it.
                if entry.on_state(tab, state) {
                    return Effects::new(Task::none(), self.close_monitor_windows(tab, windows));
                }
            }
            RdpEvent::Error(failure) => entry.on_error(tab, failure),
            RdpEvent::ErrorSource { io, at } => entry.error_source = Some((io, at)),
            RdpEvent::Connected(info) => entry.on_connected(tab, info),
            RdpEvent::GatewaySignInRefused => {
                entry.gateway_refused = true;
                entry.gateway_sign_in.refuse();
                entry.sync_chrome(tab);
            }
            RdpEvent::Redirecting { endpoint } => {
                entry.redirected = Some(endpoint);
                entry.sync_chrome(tab);
            }
            // The failure that ended the attempt before arrives as `RdpEvent::Error`; the tab stays
            // connecting until the last attempt gives up.
            RdpEvent::ConnectAttempt { attempt, of } => {
                let attempt =
                    entry
                        .first_connect
                        .begin(attempt, of, entry.target.connect.per_attempt());
                entry.connection.on_event(&TransportEvent::Attempt(attempt));
                entry.sync_chrome(tab);
            }
            RdpEvent::ConnectRetrying {
                failed,
                of,
                delay,
                reason,
            } => {
                entry
                    .connection
                    .on_event(&TransportEvent::Retrying(Retrying {
                        failed,
                        of,
                        after: delay,
                        last_error: clean_remote_text(&reason.summary, RETRY_REASON_CHARS),
                    }));
                entry.sync_chrome(tab);
            }
            RdpEvent::Reconnecting {
                attempt,
                max_attempts,
                ..
            } => {
                entry.reconnect = Some((attempt, max_attempts));
                entry.sync_chrome(tab);
            }
            RdpEvent::Desktop {
                width,
                height,
                scale,
            } => {
                entry.desktop = Some((width, height, scale));
                for_each_display(windows, tab, group, |display| {
                    display.set_negotiated_scale(scale);
                });
            }
            RdpEvent::Cursor(cursor) => {
                for_each_display(windows, tab, group, |display| match &cursor {
                    Some(cursor) => display.set_cursor(cursor.clone()),
                    None => display.clear_cursor(),
                });
            }
            // The message itself makes iced redraw the display; the first one shows it.
            RdpEvent::Frame => entry.on_frame(tab, windows),
            RdpEvent::ClipboardOffered => {
                if !admits_server_copy(windows, tab, group) {
                    tracing::debug!("server copy ignored: tab not in use");
                } else if let Some(session) = &entry.session {
                    return Effects::task(entry.channels.offered(session, tab, generation));
                }
            }
            RdpEvent::WebAuthnRequested { rp_id, .. } => {
                entry.webauthn.requested(&rp_id);
                entry.sync_chrome(tab);
            }
            RdpEvent::WebAuthnFinished => {
                entry.webauthn.finished();
                entry.sync_chrome(tab);
            }
            RdpEvent::WebAuthnUnsupported => {
                entry.channels.note_webauthn_unsupported();
                entry.sync_chrome(tab);
            }
        }
        Effects::none()
    }

    /// What the windows' workspaces report about RDP tabs.
    pub fn on_workspace_event(
        &mut self,
        window: window::Id,
        event: workspace::Event,
        effective: &EffectiveSettings,
        locked: &LockedFields,
        windows: &mut WindowModes,
    ) -> Effects {
        self.gate = effective.rdp_channels;
        self.sites.clone_from(&effective.rdp_webauthn_sites);
        match event {
            workspace::Event::RemoteDisplay { tab, event } => self.on_display(tab, event, windows),
            workspace::Event::TabClosed { tab, .. } => {
                let monitors = self.close_monitor_windows(tab, windows);
                self.close(tab);
                Effects::new(Task::none(), monitors)
            }
            workspace::Event::KeyboardGained { tab } => {
                // Coming back to the display offers what was copied elsewhere meanwhile.
                let read = self.entries.get_mut(&tab).and_then(|entry| {
                    (entry.session.is_some() && entry.channels.wants_refocus())
                        .then(|| entry.read_local_clipboard(tab, None))
                });
                Effects::task(read.unwrap_or_else(Task::none))
            }
            workspace::Event::LayoutRestored => {
                self.remember_policy(effective, locked);
                self.restore(window, &effective.proxy, locked.proxy, windows)
            }
            workspace::Event::TerminalResized { .. }
            | workspace::Event::TerminalZoomed { .. }
            | workspace::Event::TabDraggedOut { .. }
            | workspace::Event::ConnectRequested(_)
            | workspace::Event::OpenSession(_)
            | workspace::Event::TabAction { .. }
            | workspace::Event::ReconnectRequested { .. }
            | workspace::Event::ViewFile(_)
            | workspace::Event::FilesResized(_)
            | workspace::Event::FailureDetail { .. }
            | workspace::Event::OpenSettings(_)
            | workspace::Event::CancelHold { .. }
            | workspace::Event::CloseConfirmRequested { .. } => Effects::none(),
        }
    }

    pub(super) fn on_display(
        &mut self,
        tab: TabId,
        event: remote_display::Event,
        windows: &mut WindowModes,
    ) -> Effects {
        let Some(entry) = self.entries.get_mut(&tab) else {
            return Effects::none();
        };
        match event {
            remote_display::Event::Input(input) => {
                let Some(session) = &entry.session else {
                    return Effects::none();
                };
                // A click into the display offers what was copied elsewhere meanwhile.
                let click = entry.channels.wants_local(&input);
                let admitted = entry.channels.admit(input);
                if !admitted.send.is_empty() {
                    session.send_input(admitted.send);
                }
                let read = match admitted.hold {
                    Some(hold) => Task::batch([
                        entry.read_local_clipboard(tab, Some(hold)),
                        entry.paste_fallback(tab, hold),
                    ]),
                    None if click => entry.read_local_clipboard(tab, None),
                    None => Task::none(),
                };
                // Input held for a paste goes at once when the keyboard left the display.
                if entry.channels.holds_input() && !holds_keyboard(windows, tab, entry.group) {
                    entry.channels.release(Some(session));
                }
                Effects::task(read)
            }
            remote_display::Event::Resize(request) => {
                let changed = entry.note_request(request);
                if entry.monitors.is_some() {
                    // The monitor layout is fixed; the tab's size is kept for later.
                    Effects::none()
                } else if let Some(session) = &entry.session {
                    if changed {
                        session.request_display(request);
                    }
                    Effects::none()
                } else if entry.waiting.is_some() {
                    self.start(tab, windows)
                } else {
                    Effects::none()
                }
            }
            // Full screen is the window's (`WindowModes`), which never reports it here.
            remote_display::Event::ToggleFullscreen => Effects::none(),
        }
    }

    /// Asks for the accounts of the restored RDP tabs of `window`, to connect them in place.
    fn restore(
        &mut self,
        window: window::Id,
        proxy: &ProxyMode,
        locked_proxy: bool,
        windows: &mut WindowModes,
    ) -> Effects {
        let keys: Vec<(TabId, RdpKey)> = windows
            .workspace(window)
            .map(|workspace| {
                workspace
                    .tabs()
                    .filter(|tab| tab.content().display().is_some())
                    .filter_map(|tab| Some((tab.id(), tab.session()?.parse().ok()?)))
                    .collect()
            })
            .unwrap_or_default();
        let mut effects = Effects::none();
        for (tab, key) in keys {
            let target = match key {
                RdpKey::Saved(id) => self.saved_target(id, proxy, locked_proxy),
                RdpKey::Quick {
                    host,
                    port,
                    username,
                } => self.quick_target(
                    &QuickConnect {
                        protocol: QuickProtocol::Rdp,
                        username,
                        host,
                        port,
                        port_typed: true,
                    },
                    true,
                    proxy,
                ),
            };
            if let Some(target) = target {
                let next = self.ask_account(target, Some(tab), false);
                effects = Effects::new(Task::batch([effects.task, next.task]), effects.windows);
            }
        }
        effects
    }
}

impl Entry {
    /// The session's connection state changed; whether the session ended.
    fn on_state(&mut self, tab: TabId, state: TransportState) -> bool {
        self.follow_retarget();
        self.first_connect_state(state);
        self.connection.on_state(state);
        match self.connection.state() {
            ConnectionState::Connected => {
                self.reconnect = None;
                self.auth_failed = false;
                self.gateway_refused = false;
                self.server_sign_in.connected();
                self.gateway_sign_in.connected();
            }
            // A gateway refusal says nothing about the server's account.
            ConnectionState::Disconnected(DisconnectReason::AuthFailed { .. })
                if !self.gateway_refused =>
            {
                self.auth_failed = true;
                self.server_sign_in.refuse();
            }
            _ => {}
        }
        // A paste waiting on a connection that dropped does not wait for its answer.
        if !matches!(self.connection.state(), ConnectionState::Connected) {
            self.channels.release(self.session.as_ref());
        }
        self.sync_chrome(tab);
        self.connection.state().is_disconnected()
    }

    /// The server or the connection failed, with the I/O error behind it when one was reported.
    fn on_error(&mut self, tab: TabId, failure: RdpFailure) {
        self.reason = Some(clean_remote_text(&failure.summary, 300));
        let mut error = ConnectError::from(failure.detail);
        error.summary = Some(failure.summary);
        if let Some((io, at)) = self.error_source.take() {
            error.io = Some(io);
            error.at = at;
        }
        self.connection.set_connect_error(Some(error));
        self.sync_chrome(tab);
    }

    /// The session connected (or reconnected), to the server or one it was redirected to.
    fn on_connected(&mut self, tab: TabId, info: ConnectionInfo) {
        self.reason = None;
        // What the gateway turned off stays off for this tab's session.
        if let Some(limits) = info.gateway_limits {
            self.channels.limit(limits, self.session.as_ref());
        }
        self.graphics_fallback = info.graphics_pipeline_failed;
        // A reconnect after a lost link starts at the saved server again.
        self.redirected = (info.endpoint != self.target.endpoint()).then_some(info.endpoint);
        self.certificate = Some(info.certificate);
        self.sync_chrome(tab);
    }

    /// A frame arrived: the first one shows the desktop, each marks the tab changed.
    fn on_frame(&mut self, tab: TabId, windows: &mut WindowModes) {
        if !self.first_frame {
            self.first_frame = true;
            self.sync_chrome(tab);
        }
        if let Some(workspace) = windows
            .find_tab(tab)
            .and_then(|window| windows.workspace_mut(window))
        {
            workspace.mark_changed(tab);
        }
    }
}
