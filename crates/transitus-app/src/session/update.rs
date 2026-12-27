//! What a session tab does with its messages: pump output and transport events, port forward
//! reports, prompt answers, status bar buttons, zoom saves and the windows' workspace events.

use iced::{Task, window};
use transitus_core::settings::{EffectiveSettings, LockedFields};
use transitus_proto::transport::TransportEvent;
use transitus_ssh::events::SshEvent;
use transitus_ssh::hostkey::ChangedHostKey;
use transitus_term::parser::TermEvent;
use transitus_term::session_log::SessionLogger;

use super::connect::ConnectionState;
use super::forwards::ForwardEvent;
use super::prompt::{self, Outcome};
use super::pump::{Chunk, PumpEvent};
use super::spec::{SavedSession, SessionKey};
use super::status_bar::{BarAction, Warning};
use super::{Effects, Entry, Live, Message, Sessions, ZOOM_SAVE_DELAY, clamp_u16};
use crate::strings;
use crate::window_modes::WindowModes;
use crate::workspace::{self, TabId};

impl Sessions {
    pub fn update(
        &mut self,
        message: Message,
        effective: &EffectiveSettings,
        locked: &LockedFields,
        windows: &mut WindowModes,
    ) -> Effects {
        match message {
            Message::Pump {
                tab,
                generation,
                event,
            } => self.on_pump(tab, generation, event, effective, windows),
            Message::Drain { tab } => self.drain_output(tab, windows),
            Message::LogChanged { tab } => self.on_log_changed(tab, windows),
            Message::LogDue { tab } => {
                if let Some(entry) = self.entries.get_mut(&tab) {
                    entry.log_due_scheduled = false;
                }
                self.on_log_changed(tab, windows)
            }
            Message::ZoomSettled { tab, stamp } => {
                self.save_zoom(tab, stamp, effective, locked, windows);
                Effects::none()
            }
            Message::Forwards {
                tab,
                generation,
                event,
            } => {
                self.on_forwards(tab, generation, event);
                Effects::none()
            }
            Message::Hub(event) => {
                let outcome = self.prompts.on_hub(event);
                self.focus(outcome)
            }
            Message::Prompt(message) => match self.prompts.update(message) {
                Outcome::Connect { spec, tab } => {
                    self.connect_spec(*spec, tab, effective, locked, windows)
                }
                Outcome::Override { change, typed } => self.run_override(*change, typed),
                Outcome::Copy(text) => Effects::task(iced::clipboard::write(text)),
                outcome => self.focus(outcome),
            },
            Message::Bar(tab, BarAction::Reconnect | BarAction::Disconnect)
                if self.held.contains(&tab) =>
            {
                Effects::none()
            }
            Message::Bar(tab, BarAction::Reconnect) => {
                self.reconnect(tab, effective, locked, windows)
            }
            Message::Bar(tab, BarAction::Disconnect) => {
                self.disconnect(tab);
                Effects::none()
            }
            // The panel and the details window live in the app, which handles both before they
            // reach the registry (see `sftp`).
            Message::Bar(_, BarAction::Sftp | BarAction::SetKeyboard(_)) => Effects::none(),
            Message::CredentialUnlocked { spec, tab, respec } => {
                let spec = match (respec, &spec.key) {
                    (true, SessionKey::Saved(id)) => {
                        match self.saved_spec(*id, effective, locked) {
                            Ok(fresh) => fresh,
                            Err(error) => return self.refuse(&error),
                        }
                    }
                    _ => *spec,
                };
                self.connect_resolving(spec, tab, true, effective, locked, windows)
            }
            Message::OverrideDone { host, port, result } => {
                let ok = result.is_ok();
                self.prompts.override_finished(&host, port, result);
                if ok {
                    self.reconnect_host(&host, port, effective, locked, windows)
                } else {
                    Effects::none()
                }
            }
        }
    }

    pub(super) fn focus(&self, outcome: Outcome) -> Effects {
        match outcome {
            Outcome::Focus => {
                Effects::task(iced::widget::operation::focus(prompt::PROMPT_INPUT_ID))
            }
            _ => Effects::none(),
        }
    }

    /// Runs the verifier's override off the UI thread.
    fn run_override(&mut self, change: ChangedHostKey, typed: String) -> Effects {
        let (host, port) = (change.host().to_owned(), change.port());
        let Some(verifier) = self.verifier.clone() else {
            self.prompts.override_finished(
                &host,
                port,
                Err(strings::SESSION_NOT_AVAILABLE.to_owned()),
            );
            return Effects::none();
        };
        Effects::task(Task::perform(
            async move {
                verifier
                    .override_changed_key(&change, &typed)
                    .await
                    .map(|outcome| {
                        let elsewhere: Vec<String> = outcome
                            .still_trusted_elsewhere
                            .iter()
                            .map(ToString::to_string)
                            .collect();
                        strings::hostkey_override_done(&elsewhere)
                    })
                    .map_err(|err| err.to_string())
            },
            move |result| Message::OverrideDone { host, port, result },
        ))
    }

    /// Reconnects the disconnected tabs of `host:port` (after a key override), each with the
    /// session as the store holds it now.
    fn reconnect_host(
        &mut self,
        host: &str,
        port: u16,
        effective: &EffectiveSettings,
        locked: &LockedFields,
        windows: &mut WindowModes,
    ) -> Effects {
        let tabs: Vec<TabId> = self
            .entries
            .iter()
            .filter(|(_, entry)| {
                entry.connection.state().is_disconnected()
                    && entry.spec.host_port() == Some((host, port))
            })
            .map(|(tab, _)| *tab)
            .collect();
        tabs.into_iter().fold(Effects::none(), |effects, tab| {
            if self.read_saved_again(tab, effective, locked) {
                effects.and(self.restart(tab, effective, windows))
            } else {
                effects
            }
        })
    }

    fn on_pump(
        &mut self,
        tab: TabId,
        generation: u64,
        event: PumpEvent,
        effective: &EffectiveSettings,
        windows: &mut WindowModes,
    ) -> Effects {
        let Some(entry) = self.entries.get_mut(&tab) else {
            return Effects::none();
        };
        if entry.generation != generation || entry.live.is_none() {
            return Effects::none();
        }
        let reconnecting = *entry.connection.state() == ConnectionState::Reconnecting;
        match event {
            PumpEvent::Output(Chunk(bytes)) => {
                entry.on_output(bytes, generation);
                if !entry.drain_scheduled {
                    return self.drain_output(tab, windows);
                }
            }
            PumpEvent::Idle => entry.check_log(),
            PumpEvent::Transport(event) => {
                entry.on_transport(tab, &event);
                // The lifecycle reconnected after a loss: the output of the lost connection is
                // history by now.
                if reconnecting
                    && effective.clear_scrollback_on_reconnect
                    && *entry.connection.state() == ConnectionState::Connected
                {
                    self.clear_scrollback(tab, windows);
                }
            }
            PumpEvent::Ssh(event) => entry.on_ssh(&event),
            PumpEvent::RemoteEcho(echo) => entry.status.set_remote_echo(echo),
            PumpEvent::Ended => entry.on_pump_ended(tab),
        }
        Effects::none()
    }

    /// Shows what the port forwards of the tab's current connection did.
    fn on_forwards(&mut self, tab: TabId, generation: u64, event: ForwardEvent) {
        let Some(entry) = self.entries.get_mut(&tab) else {
            return;
        };
        if entry.generation != generation || entry.live.is_none() {
            return;
        }
        match event {
            ForwardEvent::Active(forwards) => entry.status.set_forwards(forwards),
            ForwardEvent::Added(_) | ForwardEvent::Removed(_) => {
                let running = entry
                    .live
                    .as_ref()
                    .and_then(|live| live.forwards.as_ref())
                    .map(|driver| driver.control().snapshot())
                    .unwrap_or_default();
                entry
                    .status
                    .set_forwards(running.into_iter().map(|info| info.kind).collect());
            }
            ForwardEvent::Failed { forward, error } => {
                entry.status.warn(Warning::Forward { forward, error });
            }
        }
    }

    /// Shows an error of `tab`'s session log and goes on with the output the log held back.
    fn on_log_changed(&mut self, tab: TabId, windows: &mut WindowModes) -> Effects {
        let Some(entry) = self.entries.get_mut(&tab) else {
            return Effects::none();
        };
        entry.check_log();
        if entry.backlog.is_empty() || entry.drain_scheduled {
            return Effects::none();
        }
        self.drain_output(tab, windows)
    }

    /// Parses the next piece of `tab`'s backlog with one bounded parser call, returns the pump's
    /// credit for each chunk that finished, and asks for another [`Message::Drain`] while output
    /// is left. One call per message keeps each UI update within about a frame, so a host that
    /// sends costly sequences slows its own tab instead of freezing every window.
    ///
    /// While the tab's session log is full nothing is parsed, so the pump gets no credit back and
    /// the host waits: only this tab slows to the speed of the disk. It goes on when the log has
    /// room ([`Message::LogChanged`]) or stopped because the disk wrote nothing for too long
    /// ([`Message::LogDue`]).
    fn drain_output(&mut self, tab: TabId, windows: &mut WindowModes) -> Effects {
        let Some(entry) = self.entries.get_mut(&tab) else {
            return Effects::none();
        };
        entry.drain_scheduled = false;
        if let Some(wait) = entry.logger.as_ref().and_then(SessionLogger::hold) {
            if entry.log_due_scheduled {
                return Effects::none();
            }
            entry.log_due_scheduled = true;
            return Effects::task(Task::perform(
                async move { tokio::time::sleep(wait).await },
                move |()| Message::LogDue { tab },
            ));
        }
        let mut bell = false;
        let mut fed = false;
        let mut title = None;
        let finished = match windows.terminal_mut(tab) {
            Some(terminal) => {
                let finished = entry.backlog.step(|bytes| {
                    fed = true;
                    terminal.feed_step(bytes)
                });
                let mut title_changed = false;
                for event in terminal.drain_events() {
                    match event {
                        TermEvent::Bell => bell = true,
                        TermEvent::TitleChanged => title_changed = true,
                        _ => {}
                    }
                }
                if title_changed {
                    title = Some(terminal.parser().title().to_owned());
                }
                finished.into_iter().collect()
            }
            None => entry.backlog.clear(),
        };
        if (fed || bell || title.is_some())
            && let Some(workspace) = windows
                .find_tab(tab)
                .and_then(|window| windows.workspace_mut(window))
        {
            if bell {
                workspace.ring_bell(tab);
            } else if fed {
                workspace.mark_changed(tab);
            }
            if title.is_some() {
                workspace.set_tab_host_title(tab, title);
            }
        }
        for generation in finished {
            if generation == entry.generation
                && let Some(live) = &entry.live
            {
                live.pump.consumed();
            }
        }
        if entry.backlog.is_empty() {
            return Effects::none();
        }
        entry.drain_scheduled = true;
        Effects::task(Task::done(Message::Drain { tab }))
    }

    /// Acts on what the windows' workspaces report (drained in `App::after_windows_changed`).
    pub fn on_workspace_event(
        &mut self,
        window: window::Id,
        event: workspace::Event,
        effective: &EffectiveSettings,
        locked: &LockedFields,
        windows: &mut WindowModes,
    ) -> Effects {
        match event {
            workspace::Event::TerminalResized { tab, rows, cols } => {
                if let Some(live) = self.entries.get(&tab).and_then(|entry| entry.live.as_ref()) {
                    live.pump.resize(clamp_u16(cols), clamp_u16(rows));
                }
                Effects::none()
            }
            workspace::Event::TerminalZoomed { tab, .. } => self.on_zoomed(tab),
            workspace::Event::TabClosed { tab, .. } => {
                self.close(tab);
                Effects::none()
            }
            workspace::Event::LayoutRestored => self.restore(window, effective, locked, windows),
            workspace::Event::TabDraggedOut { .. } => Effects::none(),
            // Remote displays belong to `rdp_session`.
            workspace::Event::RemoteDisplay { .. } | workspace::Event::KeyboardGained { .. } => {
                Effects::none()
            }
            // A tile's connect prompt and a tab's menu go through the app, like the session
            // tree's requests.
            workspace::Event::ConnectRequested(_)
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

    /// Connects the restored tabs of `window` that carry a session key.
    fn restore(
        &mut self,
        window: window::Id,
        effective: &EffectiveSettings,
        locked: &LockedFields,
        windows: &mut WindowModes,
    ) -> Effects {
        let tabs: Vec<(TabId, String)> = windows
            .workspace(window)
            .map(|workspace| {
                workspace
                    .tabs()
                    .filter_map(|tab| Some((tab.id(), tab.session()?.to_owned())))
                    .collect()
            })
            .unwrap_or_default();
        let mut effects = Effects::none();
        for (tab, key) in tabs {
            let spec = match key.parse::<SessionKey>() {
                Ok(SessionKey::Saved(id)) => self.saved_spec(id, effective, locked),
                Ok(SessionKey::Quick(quick)) => self.quick_spec(&quick, effective, locked),
                Err(()) => continue,
            };
            effects = effects.and(match spec {
                Ok(spec) => self.connect_spec(spec, Some(tab), effective, locked, windows),
                Err(error) => self.refuse(&error),
            });
        }
        effects
    }

    /// A zoom of `tab`: a saved session gets the size once the zoom has been still for
    /// [`ZOOM_SAVE_DELAY`]; a quick connect keeps it on its terminal only.
    fn on_zoomed(&mut self, tab: TabId) -> Effects {
        let Some(entry) = self.entries.get_mut(&tab) else {
            return Effects::none();
        };
        if !matches!(entry.spec.key, SessionKey::Saved(_)) || self.data_dir.is_none() {
            return Effects::none();
        }
        entry.zoom_stamp += 1;
        let stamp = entry.zoom_stamp;
        Effects::task(Task::perform(
            async { tokio::time::sleep(ZOOM_SAVE_DELAY).await },
            move |()| Message::ZoomSettled { tab, stamp },
        ))
    }

    /// Writes the zoom `tab` has settled on into its saved session, or clears the stored size
    /// when the tab is back at its configured size, then lets the open terminals take it. A
    /// write that fails leaves the tab zoomed.
    fn save_zoom(
        &mut self,
        tab: TabId,
        stamp: u64,
        effective: &EffectiveSettings,
        locked: &LockedFields,
        windows: &mut WindowModes,
    ) {
        let (Some(entry), Some(dir)) = (self.entries.get(&tab), self.data_dir.clone()) else {
            return;
        };
        let SessionKey::Saved(id) = entry.spec.key else {
            return;
        };
        if entry.zoom_stamp != stamp {
            return;
        }
        let Some(size) = windows.terminal_mut(tab).map(|terminal| terminal.zoom()) else {
            return;
        };
        match SavedSession::set_font_size(&dir, id, size) {
            Ok(true) => self.reapply_profiles(effective, locked, windows),
            Ok(false) => {}
            Err(error) => tracing::warn!(%error, "the terminal zoom could not be saved"),
        }
    }
}

impl Entry {
    /// Logs and captures a chunk of output of connection number `generation` and queues it for
    /// the parser.
    fn on_output(&mut self, bytes: Vec<u8>, generation: u64) {
        if let Some(logger) = &self.logger {
            logger.log_raw(&bytes);
        }
        self.check_log();
        if let Some(capture) = &mut self.capture {
            capture.feed(&bytes);
        }
        self.backlog.push(bytes, generation);
    }

    /// Warns once when the session log stopped on a write error.
    fn check_log(&mut self) {
        if let Some(err) = self.logger.as_ref().and_then(SessionLogger::take_error) {
            self.status.warn(Warning::SessionLog {
                error: err.to_string(),
            });
        }
    }

    fn on_transport(&mut self, tab: TabId, event: &TransportEvent) {
        if let Some(live) = &self.live {
            self.connection.set_connect_error(live.errors.take());
        }
        if self.connection.on_event(event) {
            if let Some(exit) = self.live.as_ref().and_then(Live::shell_exit) {
                self.connection.set_shell_exit(exit);
            }
            tracing::info!(
                ?tab,
                protocol = ?self.spec.protocol(),
                state = %strings::connection_state_label(self.connection.state()),
                "session state changed"
            );
        }
        if self.connection.state().is_disconnected() {
            self.stop();
        }
    }

    fn on_ssh(&mut self, event: &SshEvent) {
        match event {
            SshEvent::SessionEnded { end } => {
                self.connection.set_session_ended(end);
            }
            // A jump host signing in leaves the destination's attempt counting.
            SshEvent::SigningIn { host, port, limit }
                if self.spec.host_port() == Some((host.as_str(), *port)) =>
            {
                self.connection.signing_in(*limit);
            }
            _ => {}
        }
        self.status.on_ssh_event(event);
    }

    fn on_pump_ended(&mut self, tab: TabId) {
        if let Some(live) = &self.live {
            self.connection.set_connect_error(live.errors.take());
        }
        if self.connection.pump_ended() {
            tracing::info!(
                ?tab,
                state = %strings::connection_state_label(self.connection.state()),
                "session ended"
            );
        }
        self.stop();
    }
}
