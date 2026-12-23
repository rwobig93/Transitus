use iced::widget::column;

use super::*;

impl VncTab {
    pub(super) fn message(&self, action: Action) -> TabMessage {
        TabMessage {
            id: self.id(),
            action,
        }
    }

    pub fn update(&mut self, message: TabMessage) -> Task<TabMessage> {
        if message.id != self.id() {
            return Task::none();
        }
        match message.action {
            Action::Reconnect => {
                if let Some(tab) = self.tab {
                    self.hub.send(Message::Reconnect { tab });
                }
            }
            Action::Disconnect => {
                if !self.held {
                    self.disconnect();
                }
            }
            Action::ViewOnly(view_only) => {
                self.view_only = view_only;
                if let Some(handle) = self.handle() {
                    handle.set_view_only(view_only);
                }
            }
            Action::ForgetIdentity => self.forget_identity(),
            Action::LocalClipboard(Some(text)) => return self.offer_clipboard(text),
            Action::LocalClipboard(None) => {}
            Action::ClipboardSent(result) => {
                if let Err(err) = result {
                    tracing::debug!(error = %strings::vnc_clipboard_failed(&err), "VNC clipboard");
                }
            }
            Action::Monitors(request) => {
                if let Some(tab) = self.tab {
                    self.hub.send(Message::Monitors { tab, request });
                }
            }
            Action::SetKeyboard(claim) => {
                if let Some(tab) = self.tab {
                    self.hub.send(Message::SetKeyboard { tab, claim });
                }
            }
        }
        Task::none()
    }

    /// What the display asked for (the workspace routed it as `Event::RemoteDisplay`): input
    /// goes to the server, unless view-only.
    pub fn on_display_event(&mut self, event: remote_display::Event) {
        match event {
            remote_display::Event::Input(events) => self.send_input(events),
            // The window size is not requested from the server (SetDesktopSize is sent only
            // for "Fit remote to monitors"); the scale mode fits the image and the
            // negotiated scale stays 1.0. Full screen belongs to the window, which `WindowModes`
            // toggles. Only a tab waiting for its first showing reacts: a display that is not
            // drawn reports no size, so the first one means the tab is shown.
            remote_display::Event::Resize(_) => {
                if let (true, Some(tab)) = (self.start_pending, self.tab) {
                    self.start(tab);
                }
            }
            remote_display::Event::ToggleFullscreen => {}
        }
    }

    /// Focus came back: offer what was copied elsewhere meanwhile, if allowed.
    pub(super) fn on_keyboard_gained(&self) -> Task<TabMessage> {
        if self.recipe.target.settings.clipboard.to_remote()
            && !self.view_only
            && self.state == TabState::Connected
        {
            let id = self.id();
            iced::clipboard::read().map(move |text| TabMessage {
                id,
                action: Action::LocalClipboard(text),
            })
        } else {
            Task::none()
        }
    }

    pub(super) fn send_input(&mut self, events: Vec<transitus_display::RemoteInputEvent>) {
        let Some(handle) = self.live.as_ref().map(|live| live.handle.clone()) else {
            return;
        };
        if self.view_only {
            return;
        }
        for event in events {
            for outbound in self.input.translate(event) {
                let queued = match outbound {
                    Outbound::Key {
                        down,
                        keysym,
                        keycode,
                    } => handle.key(down, keysym, keycode),
                    Outbound::Pointer { buttons, x, y } => handle.pointer(buttons, x, y),
                };
                if !queued {
                    tracing::debug!("VNC input dropped: the connection is not keeping up");
                }
            }
        }
    }

    pub(super) fn offer_clipboard(&mut self, text: String) -> Task<TabMessage> {
        if self.offered.as_deref() == Some(text.as_str()) || text.is_empty() {
            return Task::none();
        }
        let Some(handle) = self.handle().cloned() else {
            return Task::none();
        };
        self.offered = Some(text.clone());
        let sent = self
            .clipboard
            .send(ClipboardContent::Text(text), move |content| {
                let ClipboardContent::Text(text) = content;
                handle.send_clipboard(text)
            });
        let id = self.id();
        Task::perform(sent, move |result| TabMessage {
            id,
            action: Action::ClipboardSent(result),
        })
    }

    /// The tab body around `display`: the bar, then the display, the failure or the state,
    /// whichever the connection calls for. Questions are dialogs over the window, not bodies.
    pub fn view<'a>(&'a self, display: &'a RemoteDisplay) -> Element<'a, workspace::Message> {
        let id = self.id();
        let wrap =
            move |message: TabMessage| workspace::Message::Chrome(ChromeMessage::new(id, message));
        let body: Element<'_, workspace::Message> =
            if let Some((source, windows)) = self.split_shown {
                // The screens are in their own windows; drawing the desktop here as well
                // would only upload it twice.
                let server = source == SplitSource::ServerReported;
                container(
                    text(strings::vnc_split_summary(windows, server))
                        .style(crate::theme::secondary_text),
                )
                .center(Length::Fill)
                .into()
            } else if self.shows_display() {
                let chords = self.action_bar() && self.can_send_keys();
                let display = display.view().map(workspace::Message::RemoteDisplay);
                self.bar.over_tab(display, id, chords)
            } else if let Some((report, tab)) = self.failure_shown().zip(self.tab) {
                FailurePanel::new(
                    report.clone(),
                    workspace::Message::FailureDetail(tab, report.clone()),
                )
                .action(
                    strings::FAILURE_RETRY,
                    failure_panel::RETRY_ID,
                    wrap(self.message(Action::Reconnect)),
                )
                .view()
            } else if let Some(clock) = &self.clock {
                let heading = match self.state {
                    TabState::Reconnecting { .. } => strings::CONNECT_RECONNECTING,
                    _ => strings::CONNECT_CONNECTING,
                };
                let mut card = ConnectingView::new(heading, Some(clock), Instant::now())
                    .line(self.recipe.target.route())
                    .controls(cancel_button(wrap(self.message(Action::Disconnect))));
                if let Some(error) = &self.last_attempt_error {
                    card = card.line(error.clone());
                }
                card.view()
            } else {
                container(text(self.summary()).style(crate::theme::secondary_text))
                    .center(Length::Fill)
                    .into()
            };
        // Exit full screen stays reachable whatever the body is.
        let body = if self.bar.is_fullscreen() && !self.shows_display() {
            self.bar.over_tab(body, id, false)
        } else {
            body
        };
        column![self.bar(self.keyboard_cue(display)).map(wrap), body]
            .height(Length::Fill)
            .into()
    }

    /// Whether the body is the remote display: connected (or reconnecting) with the screens not
    /// in their own windows.
    pub(super) fn shows_display(&self) -> bool {
        self.split_shown.is_none()
            && self.info.is_some()
            && matches!(
                self.state,
                TabState::Connected | TabState::Reconnecting { .. }
            )
    }

    /// The keyboard cue of the bar: whether `display` holds the keyboard, shown while
    /// the display is. `None` when the body is something else, where "click the display" would
    /// mislead.
    pub(super) fn keyboard_cue(&self, display: &RemoteDisplay) -> Option<bool> {
        self.shows_display().then(|| display.has_keyboard())
    }

    /// What the password dialog's user name field starts with: the session's or the one typed in
    /// the connect bar.
    pub fn password_username(&self) -> String {
        self.recipe
            .target
            .settings
            .username
            .clone()
            .unwrap_or_default()
    }

    /// The vault the password dialog's saved credentials come from.
    pub fn vault(&self) -> Option<&Arc<Mutex<Vault>>> {
        self.recipe.vault.as_ref()
    }

    /// Where the tab stands as the password dialog says it, with the policy's word when the
    /// stored credential's source is blocked.
    pub fn password_summary(&self) -> String {
        let summary = self.summary();
        if self.source_blocked {
            format!("{summary}; {}", strings::CREDENTIAL_SOURCE_BLOCKED)
        } else {
            summary
        }
    }

    /// Whether the ended connection calls for the password dialog: no password is stored, and
    /// the server needs one or refused the one typed in.
    pub fn wants_password(&self) -> bool {
        matches!(self.state, TabState::Closed { .. })
            && !self.recipe.has_stored_password()
            && (self.needs_password
                || self
                    .failure
                    .as_ref()
                    .is_some_and(|report| report.reason == FailureReason::SignInFailed))
    }

    /// Whether a question waits on the tab.
    #[cfg(test)]
    pub fn is_asking(&self) -> bool {
        self.asking
    }

    /// What the failure panel reports once no question waits on the tab: the connection ended
    /// with an error (a cancelled password question leaves it, with Retry).
    pub(super) fn failure_shown(&self) -> Option<&FailureReport> {
        self.failure.as_ref().filter(|_| !self.asking)
    }

    pub(super) fn state_label(&self) -> String {
        match &self.state {
            TabState::Idle | TabState::Connecting => strings::VNC_STATE_CONNECTING.to_owned(),
            TabState::Connected => strings::VNC_STATE_CONNECTED.to_owned(),
            TabState::Reconnecting {
                attempt,
                max_attempts,
                reason,
            } => strings::vnc_state_reconnecting(*attempt, *max_attempts, &reason.summary),
            TabState::Closed { .. } if self.needs_password => {
                strings::VNC_NEEDS_PASSWORD.to_owned()
            }
            TabState::Closed { error: None } => strings::VNC_STATE_DISCONNECTED.to_owned(),
            TabState::Closed { error: Some(error) } => strings::vnc_state_failed(&error.summary),
        }
    }

    /// What the tab says about itself in the details window: the summary, the connection,
    /// security and desktop facts, and the standing warnings.
    pub fn details(&self) -> SessionDetails {
        let info = self.info.as_ref();
        let target = &self.recipe.target;
        SessionDetails::new(self.summary())
            .section(
                strings::SESSION_DETAILS_CONNECTION,
                [
                    (
                        strings::SESSION_DETAIL_PROTOCOL,
                        Some(strings::VNC_PROTOCOL_LABEL.to_owned()),
                    ),
                    (strings::SESSION_DETAIL_ENDPOINT, Some(target.address())),
                    (strings::SESSION_DETAIL_ROUTE, target.jump_route()),
                    (strings::SESSION_DETAIL_STATE, Some(self.state_label())),
                ],
            )
            .section(
                strings::SESSION_DETAILS_SECURITY,
                [
                    (
                        strings::SESSION_DETAIL_SECURITY_TYPE,
                        info.map(|info| strings::vnc_negotiated(info.security)),
                    ),
                    (
                        strings::SESSION_DETAIL_PROTECTION,
                        info.map(|info| strings::vnc_protection(info.classification())),
                    ),
                    (
                        strings::SESSION_DETAIL_IDENTITY_KIND,
                        info.and_then(|info| info.identity.as_ref())
                            .map(|identity| {
                                strings::vnc_identity_kind_label(identity.kind).to_owned()
                            }),
                    ),
                    (
                        strings::SESSION_DETAIL_IDENTITY_FINGERPRINT,
                        info.and_then(|info| info.identity.as_ref())
                            .map(|identity| clean_remote_text(&identity.fingerprint, MAX_NAME)),
                    ),
                ],
            )
            .section(
                strings::SESSION_DETAILS_SESSION,
                [
                    (
                        strings::SESSION_DETAIL_DESKTOP_SIZE,
                        info.map(|info| {
                            strings::session_detail_size(info.width.into(), info.height.into())
                        }),
                    ),
                    (
                        strings::SESSION_DETAIL_DESKTOP_NAME,
                        info.map(|info| clean_remote_text(&info.name, MAX_NAME))
                            .filter(|name| !name.is_empty()),
                    ),
                ],
            )
            .warnings(self.warnings().into_iter().map(str::to_owned))
    }

    /// The bar's line: the connection state, the server and what was negotiated.
    pub fn summary(&self) -> String {
        let state = self.state_label();
        let route = match &self.info {
            Some(info) => format!(
                "{} ({})",
                clean_remote_text(&info.name, MAX_NAME),
                self.recipe.target.route()
            ),
            None => self.recipe.target.route(),
        };
        let mut detail = self
            .info
            .as_ref()
            .map(|info| strings::vnc_negotiated(info.security));
        if self.features.qemu_key_event()
            && let Some(detail) = &mut detail
        {
            detail.push_str(", ");
            detail.push_str(strings::VNC_QEMU_KEYS);
        }
        strings::vnc_summary(&state, &route, detail.as_deref())
    }

    pub(super) fn bar(&self, keyboard: Option<bool>) -> Element<'_, TabMessage> {
        let mode = if self.view_only {
            strings::VNC_INTERACTIVE
        } else {
            strings::VNC_VIEW_ONLY
        };
        let toggle = ButtonKind::Secondary
            .compact(mode)
            .on_press(self.message(Action::ViewOnly(!self.view_only)));
        let forget = ButtonKind::Secondary
            .compact(strings::VNC_FORGET_IDENTITY)
            .on_press(self.message(Action::ForgetIdentity));
        let mut summary = row![].spacing(8).align_y(Alignment::Center);
        if let Some(captured) = keyboard {
            summary = summary.push(cue::view(
                captured,
                self.message(Action::SetKeyboard(!captured)),
            ));
        }
        summary = summary.push(ClippedLine::new(self.summary(), 13).view());
        for (label, request) in self.monitor_buttons() {
            summary = summary.push(
                ButtonKind::Secondary
                    .compact(label)
                    .on_press(self.message(Action::Monitors(request))),
            );
        }
        let summary = summary.push(forget).push(toggle);
        let mut lines = column![summary].spacing(2);
        if let Some(note) = &self.identity_note {
            lines = lines.push(ClippedLine::new(note.as_str(), 13).view());
        }
        if let Some(note) = &self.layout_note {
            lines = lines.push(
                ClippedLine::new(note.as_str(), 13)
                    .style(text::danger)
                    .view(),
            );
        }
        container(lines)
            .padding([2, 8])
            .width(Length::Fill)
            .style(style::card)
            .into()
    }
}
