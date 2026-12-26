use super::*;

impl VncTab {
    /// Gives the tab its id without connecting: it connects at `start` or at the user's
    /// Reconnect.
    pub fn defer_start(&mut self, tab: TabId) {
        self.tab = Some(tab);
        self.start_pending = true;
    }

    /// Whether the tab waits for its first showing to connect (`defer_start`).
    pub fn start_pending(&self) -> bool {
        self.start_pending
    }

    /// Starts the first connection once the tab has its id.
    pub fn start(&mut self, tab: TabId) {
        self.tab = Some(tab);
        self.claim_on_connect = true;
        self.connect();
    }

    /// Whether the display should take the keyboard now that the connection is up; asked once
    /// per request.
    pub fn take_keyboard_claim(&mut self) -> bool {
        std::mem::take(&mut self.claim_on_connect) && !self.view_only
    }

    pub(super) fn connect(&mut self) {
        self.connect_with(None);
    }

    /// Connects with `typed`, a password from the password dialog that replaces the stored
    /// one for this connection only. Without one the stored password is read first; a linked
    /// credential's is fetched off the UI thread and the connection starts when
    /// [`Message::StoredRead`] brings it ([`Self::stored_read`]).
    pub(super) fn connect_with(&mut self, typed: Option<&[u8]>) {
        let Some(tab) = self.tab else {
            return;
        };
        #[cfg(test)]
        {
            self.spawned_with = typed.map(<[u8]>::to_vec);
        }
        self.start_pending = false;
        self.live = None;
        self.needs_password = false;
        self.fetching = None;
        self.source_blocked = false;
        self.generation += 1;
        if tokio::runtime::Handle::try_current().is_err() {
            self.close(Some(RfbFailure::message(
                FailureKind::Transport,
                strings::VNC_NO_RUNTIME,
            )));
            return;
        }
        if let Some(typed) = typed {
            self.spawn_connection(Password::Typed(typed));
            return;
        }
        // A one-time connect signs in with its typed password on every connect of the tab.
        if let Some(password) = self.recipe.target.typed_password() {
            let password = Zeroizing::new(password.as_bytes().to_vec());
            self.spawn_connection(Password::Typed(&password));
            return;
        }
        match self.recipe.stored_read() {
            StoredRead::Now(stored) => self.connect_stored(&stored),
            StoredRead::Fetch(read) => {
                let cancelled = Arc::new(AtomicBool::new(false));
                self.fetching = Some(Arc::clone(&cancelled));
                let hub = self.hub.clone();
                let generation = self.generation;
                tokio::spawn(async move {
                    let stored = read.await;
                    hub.send(Message::StoredRead {
                        tab,
                        generation,
                        stored: Arc::new(stored),
                    })
                });
                self.state = TabState::Connecting;
                self.failure = None;
                let timeout = self.recipe.target.connect.per_attempt();
                self.clock = Some(ConnectClock::start(Instant::now(), Some(timeout)));
            }
        }
    }

    /// The stored password of connection `generation` was fetched from its source: the
    /// connection starts with it, unless the user disconnected meanwhile.
    pub fn stored_read(&mut self, generation: u64, stored: &Stored) {
        if !self.is_current(generation) {
            return;
        }
        let Some(cancelled) = self.fetching.take() else {
            return;
        };
        if cancelled.load(Ordering::SeqCst) {
            self.close(None);
            return;
        }
        self.connect_stored(stored);
    }

    pub(super) fn connect_stored(&mut self, stored: &Stored) {
        if self.chosen_credential && stored.not_a_password {
            self.close(Some(RfbFailure::message(
                FailureKind::Transport,
                strings::VNC_CREDENTIAL_NOT_PASSWORD,
            )));
            return;
        }
        self.source_blocked = stored.blocked;
        let password = stored.password.as_deref().map(Vec::as_slice);
        self.spawn_connection(Password::Stored(password));
    }

    /// Starts the connection of the current generation, signing in with `password`.
    pub(super) fn spawn_connection(&mut self, password: Password<'_>) {
        let Some(tab) = self.tab else {
            return;
        };
        let generation = self.generation;
        let prompter = Arc::new(TabPrompter {
            hub: self.hub.clone(),
            tab,
            generation,
            unverified_logins: self.unverified_logins.clone(),
        });
        let hub = self.hub.clone();
        let deliver = move |event| {
            hub.send(Message::Session {
                tab,
                generation,
                event,
            })
        };
        let hub = self.hub.clone();
        let retargets: Retargets = Box::new(move |recipe, rule| {
            hub.send(Message::Retargeted {
                tab,
                generation,
                recipe,
                rule: Box::new(rule),
            })
        });
        match self.recipe.spawn(
            self.framebuffer.clone(),
            self.split.clone(),
            password,
            tab,
            prompter,
            deliver,
            retargets,
        ) {
            Ok((handle, task)) => {
                if self.view_only {
                    handle.set_view_only(true);
                }
                self.live = Some(Live {
                    handle,
                    _task: task,
                });
                self.state = TabState::Connecting;
                self.failure = None;
                let timeout = self.recipe.target.connect.per_attempt();
                self.clock = Some(ConnectClock::start(Instant::now(), Some(timeout)));
            }
            Err(error) => self.close(Some(RfbFailure::message(FailureKind::Transport, error))),
        }
    }

    /// The connection ended, for good (`error` is why, `None` when the user closed it).
    pub(super) fn close(&mut self, error: Option<RfbFailure>) {
        let was_connected = matches!(
            self.state,
            TabState::Connected | TabState::Reconnecting { .. }
        );
        let attempts = self.first_connect.gave_up();
        let sentence = self.cause_sentence();
        self.failure = error
            .as_ref()
            .map(|error| failure_report(error, was_connected, attempts, sentence.as_deref()));
        self.error_source = None;
        self.clock = None;
        self.last_attempt_error = None;
        self.state = TabState::Closed { error };
    }

    /// The cause the closing error's I/O kind names, in plain words. It names the endpoint that
    /// failed: the jump host the error names, else the server's machine and port unless a jump
    /// host may be the one that failed.
    pub(super) fn cause_sentence(&self) -> Option<String> {
        let (io, at) = self.error_source.as_ref()?;
        let cause = FailureCause::of_io(*io)?;
        let target = &self.recipe.target;
        let endpoint = at.as_deref().and_then(Endpoint::parse).or_else(|| {
            target.chain.is_none().then(|| Endpoint {
                host: target.host.clone(),
                port: target.port,
            })
        });
        Some(cause.sentence_at(endpoint.as_ref()))
    }

    /// A first-connect attempt starts: its clock counts from now against the limit of one
    /// attempt.
    pub(super) fn attempt_started(&mut self, attempt: u32, of: u32) {
        let per_attempt = self.recipe.target.connect.per_attempt();
        let attempt = self.first_connect.begin(attempt, of, per_attempt);
        let stage = ConnectStage::Attempt {
            attempt: attempt.attempt,
            of: attempt.of,
        };
        self.clock = Some(ConnectClock::start(Instant::now(), Some(per_attempt)).at(stage));
        self.sync_clock();
    }

    /// Pauses the connect clock while a question waits on the tab.
    pub(super) fn sync_clock(&mut self) {
        let paused = self.asking;
        if let Some(clock) = &mut self.clock {
            clock.set_paused(paused, Instant::now());
        }
    }

    /// Whether a question waits on the tab; `VncSessions` keeps it in step with its dialogs.
    pub fn set_asking(&mut self, asking: bool) {
        self.asking = asking;
        self.sync_clock();
    }

    /// Whether a question of connection `generation` still applies: an identity question
    /// while that connection runs, a password question while it stays ended.
    pub fn still_asks(&self, generation: u64, asked: Asked) -> bool {
        self.is_current(generation)
            && match asked {
                Asked::Identity | Asked::Login => self.live.is_some(),
                Asked::Password => self.can_reconnect(),
            }
    }

    /// What the server showed for the pinned identity when `previous` says `identity` changed
    /// from it and the pin kept it (asked before the question is answered, the pin is still the
    /// old one).
    pub fn previous_display(
        &self,
        identity: &PresentedIdentity,
        previous: Option<Fingerprint>,
    ) -> Option<String> {
        previous.and_then(|_| {
            let pins = &self.recipe.pins;
            pins.pinned_display(&identity.host, identity.port, identity.kind)
        })
    }

    /// Admin policy: a changed server identity cannot be accepted.
    pub fn forbids_changed_update(&self) -> bool {
        self.recipe.forbid_changed_identity_update
    }

    /// Ends the connection and keeps the tab, as the tab menu and Ctrl+Shift+D do. A connect
    /// still fetching its stored password ends when the fetch returns.
    pub fn disconnect(&self) {
        if let Some(cancelled) = &self.fetching {
            cancelled.store(true, Ordering::SeqCst);
        }
        if let Some(handle) = self.handle() {
            handle.close();
        }
    }

    /// Removes the saved certificate and RA2 key of this tab's server, so the next connection
    /// asks about its identity again; the open connection stays. Says what it did in the bar.
    pub(super) fn forget_identity(&mut self) {
        let (host, port) = self.host_port();
        let endpoint = crate::session::spec::endpoint(host, port);
        let pins = &self.recipe.pins;
        let mut removed = 0;
        let mut failure = None;
        for kind in [IdentityKind::TlsCertificate, IdentityKind::Ra2PublicKey] {
            match pins.forget(host, port, kind) {
                Ok(found) => removed += usize::from(found),
                Err(error) => failure = Some(error),
            }
        }
        self.identity_note = Some(match failure {
            Some(error) => strings::vnc_identity_forget_failed(&endpoint, &error),
            None => strings::vnc_identity_forgotten(&endpoint, removed),
        });
    }

    /// Starts a new connection, as the bar's Reconnect does. A password typed into the password
    /// dialog before is not used again: the server asks for it again.
    pub fn reconnect(&mut self) {
        self.identity_note = None;
        self.connect();
    }

    /// Connects again with the saved `credential` the user chose at the password dialog, for the
    /// rest of the tab's life.
    pub fn use_saved(&mut self, credential: transitus_core::model::CredentialRef) {
        let target = &mut Arc::make_mut(&mut self.recipe).target;
        target.credential = Some(credential);
        target.inherited_login = None;
        self.chosen_credential = true;
        self.claim_on_connect = true;
        self.identity_note = None;
        self.connect_with(None);
    }

    /// Connects again with `password`, typed into the password dialog, as `username` when one was
    /// typed. It serves this connection (and its own automatic reconnects) only and is wiped when
    /// the call returns.
    pub fn use_login(&mut self, username: Option<String>, password: Zeroizing<Vec<u8>>) {
        if let Some(username) = username {
            Arc::make_mut(&mut self.recipe).target.settings.username = Some(username);
        }
        self.claim_on_connect = true;
        self.identity_note = None;
        self.connect_with(Some(&password));
    }

    /// Takes what `event` of connection `generation` announced, exactly once per event, so that
    /// the connection sends the next of its kind. An older connection is gone with its data.
    pub fn take(&self, generation: u64, event: SessionEvent) -> Taken {
        let Some(handle) = self.handle().filter(|_| self.is_current(generation)) else {
            return event.into();
        };
        match event {
            SessionEvent::Cursor => handle
                .take_cursor()
                .map_or(Taken::Event(event), Taken::Cursor),
            SessionEvent::DesktopLayout => Taken::Layouts(handle.take_layouts()),
            SessionEvent::ClipboardText => handle
                .take_clipboard_text()
                .map_or(Taken::Event(event), Taken::ClipboardText),
            SessionEvent::ClipboardOffered => {
                handle.offer_taken();
                event.into()
            }
            SessionEvent::Bell => {
                handle.bell_taken();
                event.into()
            }
            _ => event.into(),
        }
    }

    /// Applies an event of connection `generation`, which may set the pointer shape of the tab's
    /// `display`; events of older connections are dropped.
    pub fn on_session_event(
        &mut self,
        display: &mut RemoteDisplay,
        generation: u64,
        event: impl Into<Taken>,
    ) -> Task<Message> {
        if generation != self.generation {
            return Task::none();
        }
        let event = match event.into() {
            Taken::Event(event) => event,
            Taken::Cursor(cursor) => {
                if let Some(image) = cursor_image(cursor) {
                    self.last_cursor = Some(image.clone());
                    display.set_cursor(image);
                }
                return Task::none();
            }
            Taken::Layouts(layouts) => {
                for layout in layouts {
                    self.apply_layout(layout);
                }
                return Task::none();
            }
            Taken::ClipboardText(text) if self.admits_server_copy => {
                return self.receive_clipboard(async move { Ok::<_, String>(text) });
            }
            Taken::ClipboardText(_) => {
                tracing::debug!("server copy ignored: tab not in use");
                return Task::none();
            }
        };
        match event {
            SessionEvent::Link(LinkState::Connecting {
                attempt,
                of,
                last_error,
            }) => {
                self.state = TabState::Connecting;
                self.last_attempt_error = last_error.map(|error| {
                    strings::connect_attempt_failed(attempt.saturating_sub(1), of, &error.summary)
                });
                self.attempt_started(attempt, of);
            }
            SessionEvent::Link(LinkState::Reconnecting {
                attempt,
                max_attempts,
                reason,
                ..
            }) => {
                self.state = TabState::Reconnecting {
                    attempt,
                    max_attempts,
                    reason,
                };
                // Each attempt has a timeout of its own, after a back-off wait.
                self.clock = Some(ConnectClock::start(Instant::now(), None));
            }
            SessionEvent::ErrorSource { io, at } => self.error_source = Some((io, at)),
            SessionEvent::Link(LinkState::Closed { error }) => {
                self.needs_password = error
                    .as_ref()
                    .is_some_and(|error| error.kind == FailureKind::CredentialsRequired);
                self.close(error);
                self.live = None;
                self.claim_on_connect = false;
            }
            SessionEvent::Connected(info) => {
                self.info = Some(info);
                self.first_connect.connected();
                self.state = TabState::Connected;
                self.clock = None;
                self.last_attempt_error = None;
                // A connection starts with no confirmed extensions.
                self.features = ServerFeatures::default();
                self.input = VncInput::default();
                self.layout = None;
            }
            SessionEvent::Redraw => {
                if let Some(handle) = self.handle() {
                    handle.redraw_taken();
                }
            }
            // Their data arrives taken, above.
            SessionEvent::Cursor | SessionEvent::DesktopLayout | SessionEvent::ClipboardText => {}
            SessionEvent::Features(features) => self.features = features,
            SessionEvent::Bell => {}
            SessionEvent::ClipboardOffered => {
                if !self.admits_server_copy {
                    tracing::debug!("server copy ignored: tab not in use");
                } else if let Some(handle) = self.handle() {
                    let request = handle.request_clipboard();
                    return self.receive_clipboard(request);
                }
            }
        }
        Task::none()
    }

    /// Set before each clipboard event, from the displays the tab shows on.
    pub fn set_admits_server_copy(&mut self, admits: bool) {
        self.admits_server_copy = admits;
    }

    fn apply_layout(&mut self, layout: ExtendedDesktopSize) {
        if layout.is_refusal() {
            self.layout_note = Some(strings::vnc_layout_refused(&layout.status));
        } else if layout.status == LayoutStatus::Forwarded {
            // Passed on (a hypervisor to its guest): a later layout tells the outcome.
        } else {
            if layout.reason == LayoutReason::ThisClient {
                self.layout_note = None;
            }
            self.layout = Some(layout.layout);
        }
    }

    /// Brings remote clipboard text home through the bridge (timeout, size cap), when the
    /// session allows that direction.
    pub(super) fn receive_clipboard(
        &mut self,
        transfer: impl Future<Output = Result<String, String>> + Send + 'static,
    ) -> Task<Message> {
        let (Some(tab), true) = (
            self.tab,
            self.recipe.target.settings.clipboard.from_remote(),
        ) else {
            return Task::none();
        };
        let generation = self.generation;
        let received = self
            .clipboard
            .receive(async move { transfer.await.map(ClipboardContent::Text) });
        Task::perform(received, move |result| Message::ClipboardReceived {
            tab,
            generation,
            result: result.map(|ClipboardContent::Text(text)| text),
        })
    }

    /// The server's clipboard text arrived (or failed): put it on the local clipboard.
    pub fn on_clipboard_received(
        &mut self,
        generation: u64,
        result: Result<String, ClipboardError>,
    ) -> Task<Message> {
        match result {
            Ok(text) if generation == self.generation => {
                // Remember it so focusing the tab does not send it straight back.
                self.offered = Some(text.clone());
                iced::clipboard::write(text)
            }
            Ok(_) => Task::none(),
            Err(err) => {
                tracing::debug!(error = %strings::vnc_clipboard_failed(&err), "VNC clipboard");
                Task::none()
            }
        }
    }
}
