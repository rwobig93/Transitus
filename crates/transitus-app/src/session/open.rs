//! Connecting a session tab: resolving the spec and its username, building the terminal its
//! profiles describe, opening or reusing the tab and starting (or restarting) the connection.

use std::time::SystemTime;

use iced::Task;
use tokio::sync::mpsc;
use transitus_core::model::{ProfileProtocol, SessionId, TerminalGroupSettings, TerminalSettings};
use transitus_core::profiles::{PolicyBaseline, ProtocolProfileSet};
use transitus_core::settings::{EffectiveSettings, LockedFields, MouseSettings};
use transitus_core::tab_title::TabTitle;
use transitus_term::scrollback::ScrollbackConfig;
use transitus_term::session_log::{
    SessionLogConfig, SessionLogPolicy, SessionLogger, SessionMetadata, resolve_file_name,
};

use super::backlog::OutputBacklog;
use super::colors::ColorProfiles;
use super::connect::SessionConnection;
use super::default_choices::DefaultChoices;
use super::forwards::ForwardEvent;
use super::highlight::HighlightProfiles;
use super::key_mappings::KeyMappings;
use super::pump::{InputQueue, Pump, PumpEvent};
use super::spec::{
    ConnectSpec, CredentialUsername, FileProtocol, OneTimeConnect, OneTimePlan, OneTimeSubject,
    PlanTarget, SavedSession, SessionKey, SpecError, TabLook, with_chosen_login,
};
use super::status_bar::{SessionStatus, Warning};
use super::{
    Effects, Entry, FileOpen, Live, LogSettings, Message, Resolution, Sessions, clamp_u16,
    default_username, forward_policy, receiver_stream, spec,
};
use crate::local_time::LocalTime;
use crate::panels::session_tree::QuickConnect;
use crate::session_lock::UnlockHub;
use crate::strings;
use crate::widgets::terminal::{Terminal, TerminalConfig, TerminalFont};
use crate::window_modes::WindowModes;
use crate::workspace::{Content, LiveTracker, TabId, TitleRule};

impl Sessions {
    /// Connects saved session `id` in a new tab.
    pub fn connect_saved(
        &mut self,
        id: SessionId,
        effective: &EffectiveSettings,
        locked: &LockedFields,
        windows: &mut WindowModes,
    ) -> Effects {
        match self.saved_spec(id, effective, locked) {
            Ok(spec) => self.connect_spec(spec, None, effective, locked, windows),
            Err(error) => self.refuse(&error),
        }
    }

    /// Connects saved session `id` for a script or the local API: like [`Self::connect_saved`],
    /// except that the connection never opens the vault unlock dialog. A session whose tag
    /// credential is not known without that is refused.
    pub fn connect_unattended(
        &mut self,
        id: SessionId,
        effective: &EffectiveSettings,
        locked: &LockedFields,
        windows: &mut WindowModes,
    ) -> Effects {
        let profiles = self.vault.apply_tags_unattended(spec::protocol_profiles(
            self.data_dir.as_deref(),
            effective,
            locked,
        ));
        match self.saved_spec_over(id, &profiles, effective, locked) {
            Ok(spec) => self.connect_spec(spec.unattended(), None, effective, locked, windows),
            Err(error) => self.refuse(&error),
        }
    }

    /// Connects a quick-connect request in a new tab.
    pub fn connect_quick(
        &mut self,
        request: &QuickConnect,
        effective: &EffectiveSettings,
        locked: &LockedFields,
        windows: &mut WindowModes,
    ) -> Effects {
        match self.quick_spec(request, effective, locked) {
            Ok(spec) => self.connect_spec(spec, None, effective, locked, windows),
            Err(error) => self.refuse(&error),
        }
    }

    /// Connects a one-time connect resolved to `plan` in a new tab (see `spec::one_time`); RDP
    /// and VNC have their own.
    pub fn connect_one_time(
        &mut self,
        plan: OneTimePlan,
        effective: &EffectiveSettings,
        locked: &LockedFields,
        windows: &mut WindowModes,
    ) -> Effects {
        match self.one_time_spec(plan, effective, locked) {
            Ok(spec) => self.connect_spec(spec, None, effective, locked, windows),
            Err(error) => self.refuse(&error),
        }
    }

    /// What one-time connect `request` opens, over the protocol profiles as stored now.
    pub fn one_time_plan(
        &self,
        request: &OneTimeConnect,
        effective: &EffectiveSettings,
        locked: &LockedFields,
    ) -> Result<OneTimePlan, SpecError> {
        request.plan(
            self.data_dir.as_deref(),
            &self.protocol_profiles(effective, locked),
        )
    }

    /// What the one-time connect dialog shows of saved session `id`, over the protocol profiles
    /// as stored now.
    pub fn one_time_subject(
        &self,
        id: SessionId,
        effective: &EffectiveSettings,
        locked: &LockedFields,
    ) -> Result<OneTimeSubject, SpecError> {
        OneTimeSubject::read(
            self.data_dir.as_deref(),
            id,
            &self.protocol_profiles(effective, locked),
        )
    }

    pub(super) fn one_time_spec(
        &self,
        plan: OneTimePlan,
        effective: &EffectiveSettings,
        locked: &LockedFields,
    ) -> Result<ConnectSpec, SpecError> {
        let profiles = self.protocol_profiles(effective, locked);
        let spec = match &plan.target {
            PlanTarget::Session(session) => {
                let dir = self.data_dir.as_deref().ok_or(SpecError::NotFound)?;
                // The jump hosts resolve through the store, which holds the session's own.
                let SavedSession { store, .. } = SavedSession::read(dir, session.id)?;
                let mut session = session.as_ref().clone();
                if plan.login.credential.is_some() {
                    session = with_chosen_login(session, &profiles);
                }
                let mut spec = ConnectSpec::from_session(
                    &session,
                    &profiles,
                    &store,
                    &effective.proxy,
                    locked.proxy,
                )?;
                spec.folder = spec::folder_for_title(dir, &profiles.materialise(&session));
                spec
            }
            PlanTarget::Quick { request, scp } => {
                let mut spec = ConnectSpec::quick(request, &profiles, &effective.proxy)?;
                if *scp {
                    spec.files = Some(FileProtocol::Scp);
                }
                spec
            }
        };
        Ok(spec.with_one_time(plan.login))
    }

    /// The protocol profiles as stored now, which every spec resolves its session over.
    fn protocol_profiles(
        &self,
        effective: &EffectiveSettings,
        locked: &LockedFields,
    ) -> ProtocolProfileSet {
        self.vault.apply_tags(spec::protocol_profiles(
            self.data_dir.as_deref(),
            effective,
            locked,
        ))
    }

    /// Whether the saved session of `spec` may sign in with a vault credential one of its tags
    /// applies, which the vault cannot say before its first unlock: the connect asks to unlock
    /// it once first (unless the connect is unattended or nobody can answer).
    pub(super) fn waits_for_tag_credentials(&self, spec: &ConnectSpec) -> bool {
        // A credential chosen for a one-time connect is the one it signs in with.
        if spec
            .one_time
            .as_ref()
            .is_some_and(|login| login.credential.is_some())
        {
            return false;
        }
        let (SessionKey::Saved(id), Some(dir)) = (&spec.key, self.data_dir.as_deref()) else {
            return false;
        };
        // The profiles play no part in the answer, so the built-ins stand in for them.
        SavedSession::read(dir, *id).is_ok_and(|saved| {
            !saved.session.tags.is_empty()
                && ProtocolProfileSet::new(&PolicyBaseline::default())
                    .with_tag_credentials(self.vault.tag_credentials())
                    .waits_for_tag_credentials(&saved.session)
        })
    }

    pub(super) fn quick_spec(
        &self,
        request: &QuickConnect,
        effective: &EffectiveSettings,
        locked: &LockedFields,
    ) -> Result<ConnectSpec, SpecError> {
        let profiles = self.protocol_profiles(effective, locked);
        ConnectSpec::quick(request, &profiles, &effective.proxy)
    }

    pub(super) fn saved_spec(
        &self,
        id: SessionId,
        effective: &EffectiveSettings,
        locked: &LockedFields,
    ) -> Result<ConnectSpec, SpecError> {
        let profiles = self.protocol_profiles(effective, locked);
        self.saved_spec_over(id, &profiles, effective, locked)
    }

    /// [`Self::saved_spec`] resolved over `profiles`.
    fn saved_spec_over(
        &self,
        id: SessionId,
        profiles: &ProtocolProfileSet,
        effective: &EffectiveSettings,
        locked: &LockedFields,
    ) -> Result<ConnectSpec, SpecError> {
        let dir = self.data_dir.as_deref().ok_or(SpecError::NotFound)?;
        // The spec resolves the session itself, from the stored units, to learn which of them
        // the session or its profile decides and what of the login is inherited.
        let SavedSession { store, session } = SavedSession::read(dir, id)?;
        let mut spec =
            ConnectSpec::from_session(&session, profiles, &store, &effective.proxy, locked.proxy)?;
        let resolved = profiles.materialise(&session);
        spec.folder = if self.log_settings(effective, locked).needs_folder() {
            spec::folder_name(dir, &resolved)
        } else {
            spec::folder_for_title(dir, &resolved)
        };
        Ok(spec)
    }

    pub(super) fn refuse(&mut self, error: &SpecError) -> Effects {
        self.prompts.notice(strings::spec_error(error));
        Effects::none()
    }

    /// Connects `spec` into `tab` (a restored or disconnected tab) or a new tab, finding the
    /// username first when the model has none for it ([`Self::resolve_username`]).
    pub fn connect_spec(
        &mut self,
        spec: ConnectSpec,
        tab: Option<TabId>,
        effective: &EffectiveSettings,
        locked: &LockedFields,
        windows: &mut WindowModes,
    ) -> Effects {
        self.connect_resolving(spec, tab, false, effective, locked, windows)
    }

    /// [`Self::connect_spec`]; `asked_unlock` once the vault unlock for the credential's
    /// username was asked for this connect.
    pub(super) fn connect_resolving(
        &mut self,
        spec: ConnectSpec,
        tab: Option<TabId>,
        asked_unlock: bool,
        effective: &EffectiveSettings,
        locked: &LockedFields,
        windows: &mut WindowModes,
    ) -> Effects {
        if let Err(error) = spec.allowed_by(effective) {
            return self.refuse(&error);
        }
        self.log = self.log_settings(effective, locked);
        let spec = spec
            .with_forward_policy(forward_policy::forward_policy(effective))
            .with_forwarding_gate(&effective.ssh_forwarding_gate);
        if !asked_unlock
            && !spec.unattended
            && let Some(hub) = self.unlock.clone()
            && self.waits_for_tag_credentials(&spec)
        {
            return Self::ask_unlock(spec, tab, hub, true);
        }
        let mut spec = match self.resolve_username(spec, asked_unlock) {
            Resolution::Ready(spec) => spec,
            Resolution::AskUnlock(spec, hub) => return Self::ask_unlock(spec, tab, hub, false),
            Resolution::Prompt(spec, prefill) => {
                let suggestion = prefill.unwrap_or_else(default_username);
                let outcome = self.prompts.ask_username(spec, suggestion, tab);
                return self.focus(outcome);
            }
        };
        if spec.files.is_some() {
            self.file_opens.push(FileOpen { spec, tab });
            return Effects::none();
        }
        let protocol = spec.profile_protocol();
        KeyMappings::new(self.data_dir.as_deref()).apply(&mut spec.input, &spec.terminal, protocol);
        match tab {
            Some(tab) if windows.find_tab(tab).is_some() => self.attach(tab, spec, windows),
            _ => self.open(spec, windows),
        }
    }

    /// Asks `hub` to unlock the vault, then connects `spec` again without asking twice;
    /// `respec` builds the spec anew from the store first, since the vault's tags may change
    /// which credential it signs in with.
    fn ask_unlock(spec: ConnectSpec, tab: Option<TabId>, hub: UnlockHub, respec: bool) -> Effects {
        Effects::task(Task::perform(async move { hub.ask().await }, move |_| {
            Message::CredentialUnlocked {
                spec: Box::new(spec),
                tab,
                respec,
            }
        }))
    }

    /// Finds the username `spec` connects with, in the order of the `spec` module docs: the
    /// credential's (asking once to unlock the vault for it, unless `asked_unlock`, the connect
    /// is unattended or nobody can answer), else one typed this run, else the
    /// prompt. A name typed at the prompt is kept for the next connect of the session key; a name
    /// the spec brings (the stored session's) is used once and drops the kept one, so the store
    /// decides. A one-time connect neither keeps nor drops a name.
    pub(super) fn resolve_username(&mut self, spec: ConnectSpec, asked_unlock: bool) -> Resolution {
        let key = spec.key.to_string();
        if !spec.needs_username() {
            match spec.username() {
                _ if spec.is_one_time() => {}
                Some(name) if spec.username_typed => {
                    self.usernames.insert(key, name.to_owned());
                }
                _ => {
                    self.usernames.remove(&key);
                }
            }
            return Resolution::Ready(spec);
        }
        match CredentialUsername::read(self.vault.get().as_deref(), spec.credential()) {
            CredentialUsername::Found(name) => return Resolution::Ready(spec.with_username(name)),
            CredentialUsername::Locked if !asked_unlock && !spec.unattended => {
                if let Some(hub) = self.unlock.clone() {
                    return Resolution::AskUnlock(spec, hub);
                }
            }
            CredentialUsername::Locked | CredentialUsername::Absent => {}
        }
        let remembered = self.usernames.get(&key).cloned();
        match remembered {
            // Without a credential nothing is signed in silently: the remembered name only
            // fills the prompt.
            Some(name) if spec.credential().is_none() => Resolution::Prompt(spec, Some(name)),
            Some(name) => Resolution::Ready(spec.with_typed_username(name)),
            None => Resolution::Prompt(spec, None),
        }
    }

    fn log_settings(&self, effective: &EffectiveSettings, locked: &LockedFields) -> LogSettings {
        LogSettings {
            // A resolved session always sets its logging unit; this covers one that does not
            // with the admin policy's default only, as the resolver's policy baseline does.
            enabled: locked.session_logging_default && effective.session_logging_default,
            policy: SessionLogPolicy::from_settings(effective, locked),
            directory: self
                .data_dir
                .as_ref()
                .map(|dir| dir.join(transitus_core::paths::SESSION_LOG_DIR_NAME)),
            name_format: effective.session_log_name_format.clone(),
        }
    }

    /// A fresh terminal wired to `input`.
    fn terminal(&self, input: &InputQueue) -> Terminal {
        let mut terminal = Terminal::new(
            TerminalConfig::default(),
            Box::new(self.escape_policy.clone()),
            input.reply(),
        );
        terminal.set_input_sink(input.sink());
        terminal.set_reduced_motion(self.reduced_motion);
        terminal.set_mouse_settings(&self.mouse);
        terminal
    }

    /// A fresh terminal for `spec`, in the colors, with the highlight rules and the input options
    /// of its profiles.
    pub(super) fn terminal_for(&self, input: &InputQueue, spec: &ConnectSpec) -> Terminal {
        let mut terminal = self.terminal(input);
        terminal.set_input_config(spec.input.clone());
        self.apply_profiles(&mut terminal, &spec.terminal, spec.profile_protocol());
        terminal
    }

    /// Reads the color and highlight profiles `settings` choose and gives them to `terminal`,
    /// with its cursor blink, blinking text switch and scrollback limit.
    fn apply_profiles(
        &self,
        terminal: &mut Terminal,
        settings: &TerminalSettings,
        protocol: ProfileProtocol,
    ) {
        let defaults = self
            .data_dir
            .as_deref()
            .map(|dir| DefaultChoices::of(dir, protocol))
            .unwrap_or_default();
        ColorProfiles::new(self.data_dir.as_deref()).apply(terminal, settings, defaults.color);
        HighlightProfiles::new(self.data_dir.as_deref()).apply(
            terminal,
            settings,
            defaults.highlight,
        );
        Self::apply_terminal_units(terminal, settings, self.scrollback_cap);
        terminal.set_font(TerminalFont::of(settings));
    }

    /// Gives `terminal` the cursor blink, the blinking text switch and the history limit
    /// `settings` resolve to (a unit the settings leave unset is the built-in value), the
    /// history held to the administrator's `cap`. Only a changed value touches the terminal; a
    /// smaller history limit evicts the oldest history at once.
    fn apply_terminal_units(
        terminal: &mut Terminal,
        settings: &TerminalSettings,
        cap: Option<u32>,
    ) {
        let builtin = TerminalGroupSettings::builtin();
        terminal.set_default_cursor_blink(settings.cursor_blink.unwrap_or(builtin.cursor_blink));
        terminal.set_text_blink(settings.text_blink.unwrap_or(builtin.text_blink));
        Self::apply_scrollback(terminal, settings, cap);
    }

    /// Gives `terminal` the history limit `settings` resolve to, held to the administrator's
    /// `cap`.
    fn apply_scrollback(terminal: &mut Terminal, settings: &TerminalSettings, cap: Option<u32>) {
        let units = TerminalGroupSettings {
            scrollback_lines: settings
                .scrollback_lines
                .unwrap_or(TerminalGroupSettings::builtin().scrollback_lines),
            ..TerminalGroupSettings::builtin()
        };
        let limit = units.scrollback_limit();
        let limit = cap.map_or(limit, |cap| limit.min(cap));
        terminal.set_scrollback(ScrollbackConfig::for_lines(limit as usize));
    }

    /// Holds every terminal, open or later, to the administrator's `cap` on history lines
    /// (`None` lifts it). Open terminals follow at once: a cap below the history a tab holds
    /// evicts its oldest lines, and a lifted cap gives the tab its own limit back for new
    /// output, the evicted lines staying gone.
    pub fn set_scrollback_cap(&mut self, cap: Option<u32>, windows: &mut WindowModes) {
        if self.scrollback_cap == cap {
            return;
        }
        self.scrollback_cap = cap;
        for (tab, entry) in &self.entries {
            if let Some(terminal) = windows.terminal_mut(*tab) {
                Self::apply_scrollback(terminal, &entry.spec.terminal, cap);
            }
        }
    }

    /// Gives every open terminal and every later one the zoom limits and step of `mouse`.
    pub fn set_mouse_settings(&mut self, mouse: &MouseSettings, windows: &mut WindowModes) {
        if self.mouse == *mouse {
            return;
        }
        self.mouse = mouse.clone();
        for tab in self.entries.keys() {
            if let Some(terminal) = windows.terminal_mut(*tab) {
                terminal.set_mouse_settings(mouse);
            }
        }
    }

    /// The OS asks for reduced motion (or no longer does): every open terminal and every later one
    /// draws blinking text steadily while it does. The cursor blink is not touched.
    pub fn set_reduced_motion(&mut self, reduced: bool, windows: &mut WindowModes) {
        self.reduced_motion = reduced;
        for tab in self.entries.keys() {
            if let Some(terminal) = windows.terminal_mut(*tab) {
                terminal.set_reduced_motion(reduced);
            }
        }
    }

    /// Gives every open terminal what its profiles hold now (a color, highlight, key mapping or
    /// protocol profile was saved, deleted or made the default): the colors and highlight rules
    /// of the profiles its session resolves to, its own input options with the key map of its
    /// key mapping, and its tab title. A saved
    /// session is read again from the store, a quick connect resolves over its protocol's
    /// default profile; a tab whose saved session is gone keeps what it has. Input options and
    /// title are touched only when they changed. Nothing reconnects (connection units apply on
    /// the next connect) and tabs that are not terminals are skipped.
    pub fn reapply_profiles(
        &mut self,
        effective: &EffectiveSettings,
        locked: &LockedFields,
        windows: &mut WindowModes,
    ) {
        let profiles = self.protocol_profiles(effective, locked);
        let tabs: Vec<TabId> = self.entries.keys().copied().collect();
        for tab in tabs {
            let Some(entry) = self.entries.get_mut(&tab) else {
                continue;
            };
            let spec = &mut entry.spec;
            let protocol = spec.profile_protocol();
            // A one-time connect keeps the look it connected with.
            let look = (!spec.is_one_time())
                .then(|| spec.key.look(self.data_dir.as_deref(), &profiles))
                .flatten()
                .map(|mut look| {
                    KeyMappings::new(self.data_dir.as_deref()).apply(
                        &mut look.input,
                        &look.terminal,
                        protocol,
                    );
                    look
                })
                .unwrap_or_else(|| TabLook {
                    terminal: spec.terminal.clone(),
                    input: spec.input.clone(),
                });
            let input_changed = spec.input != look.input;
            let title_changed = spec.terminal.tab_title != look.terminal.tab_title;
            spec.input.clone_from(&look.input);
            spec.terminal = look.terminal;
            let settings = spec.terminal.clone();
            let Some(terminal) = windows.terminal_mut(tab) else {
                continue;
            };
            self.apply_profiles(terminal, &settings, protocol);
            if input_changed {
                terminal.set_input_config(look.input);
            }
            if title_changed {
                self.apply_title_rule(tab, windows);
            }
        }
    }

    /// The paste review's "ask again" answer for terminal `tab`: whether it asks before a
    /// multi-line paste. The tab takes it at once, and it is saved where the tab reads it
    /// ([`SessionKey::paste_question_home`]): the saved session when it sets the unit, else the
    /// protocol profile it inherits from, after which every open terminal takes its options
    /// again. A tab with nowhere to save it (no data folder, a built-in profile) keeps it for its
    /// own life.
    pub fn set_paste_question(
        &mut self,
        tab: TabId,
        ask: bool,
        effective: &EffectiveSettings,
        locked: &LockedFields,
        windows: &mut WindowModes,
    ) {
        let Some(entry) = self.entries.get_mut(&tab) else {
            if let Some(terminal) = windows.terminal_mut(tab) {
                let mut input = terminal.input_config();
                input.confirm_multiline_paste = ask;
                terminal.set_input_config(input);
            }
            return;
        };
        entry.spec.input.confirm_multiline_paste = ask;
        let (input, key) = (entry.spec.input.clone(), entry.spec.key.clone());
        if let Some(terminal) = windows.terminal_mut(tab) {
            terminal.set_input_config(input);
        }
        let Some(dir) = self.data_dir.clone() else {
            return;
        };
        let profiles = self.protocol_profiles(effective, locked);
        let saved = match key.paste_question_home(Some(&dir), &profiles) {
            Some(home) => home.set_paste_question(&dir, ask),
            None => return,
        };
        match saved {
            Ok(true) => self.reapply_profiles(effective, locked, windows),
            Ok(false) => {}
            Err(err) => {
                tracing::warn!(error = %err, "the multi-line paste question could not be saved");
            }
        }
    }

    /// Opens a new tab for `spec` and connects it.
    fn open(&mut self, spec: ConnectSpec, windows: &mut WindowModes) -> Effects {
        let input = InputQueue::default();
        let terminal = self.terminal_for(&input, &spec);
        let (placement, window_task) = windows.open_session_as(
            spec.title.clone(),
            Some(spec.key.to_string()),
            Content::Terminal(Box::new(terminal)),
            spec.is_transient(),
        );
        let effects = self.register(placement.tab, spec, input, windows);
        Effects {
            windows: Task::batch([window_task, effects.windows]),
            ..effects
        }
    }

    /// Connects `spec` into the existing tab `tab`, replacing its terminal (a restored tab
    /// holds a terminal with no session wiring).
    fn attach(&mut self, tab: TabId, spec: ConnectSpec, windows: &mut WindowModes) -> Effects {
        let input = InputQueue::default();
        let terminal = self.terminal_for(&input, &spec);
        match windows.terminal_mut(tab) {
            Some(slot) => {
                let zoom = slot.zoom();
                *slot = terminal;
                slot.set_zoom(zoom);
            }
            None => return Effects::none(),
        }
        self.register(tab, spec, input, windows)
    }

    fn register(
        &mut self,
        tab: TabId,
        spec: ConnectSpec,
        input: InputQueue,
        windows: &mut WindowModes,
    ) -> Effects {
        let mut status = SessionStatus::new(spec.protocol(), spec.endpoint());
        status.set_route(spec.route());
        let logger = self.start_log(&spec, &mut status);
        let log_changes = logger.as_ref().map(|logger| {
            let (changed, changes) = mpsc::unbounded_channel();
            logger.on_change(move || {
                let _ = changed.send(());
            });
            changes
        });
        if let (Some(logger), Some(terminal)) = (&logger, windows.terminal_mut(tab)) {
            terminal.parser_mut().set_text_sink(logger.text_sink());
        }
        let entry = Entry {
            connection: SessionConnection::new().with_timeout(spec.connect_timeout()),
            spec,
            status,
            input,
            live: None,
            generation: 0,
            logger,
            serial: None,
            backlog: OutputBacklog::default(),
            drain_scheduled: false,
            log_due_scheduled: false,
            zoom_stamp: 0,
            capture: None,
            _guard: self.tracker.as_ref().map(LiveTracker::guard),
        };
        // A tab reused for a new spec drops its old session first.
        self.entries.insert(tab, entry);
        self.apply_title_rule(tab, windows);
        let started = self.start(tab, windows);
        match log_changes {
            Some(changes) => started.and(self.deliver_log(tab, changes)),
            None => started,
        }
    }

    /// The task that brings what happens to `tab`'s session log back as messages, until the log
    /// is closed.
    fn deliver_log(&mut self, tab: TabId, changes: mpsc::UnboundedReceiver<()>) -> Effects {
        #[cfg(test)]
        if self.collected.is_some() {
            self.collected_logs.push((tab, changes));
            return Effects::none();
        }
        Effects::task(Task::run(receiver_stream(changes), move |()| {
            Message::LogChanged { tab }
        }))
    }

    /// Gives the tab the text its session and profiles choose, as of this connect.
    fn apply_title_rule(&self, tab: TabId, windows: &mut WindowModes) {
        if let Some(entry) = self.entries.get(&tab) {
            let rule = TitleRule::new(
                &entry.spec.terminal.tab_title,
                &TabTitle::default(),
                entry.spec.title_context(),
            );
            windows.set_tab_title_rule(tab, rule);
        }
    }

    fn start_log(&self, spec: &ConnectSpec, status: &mut SessionStatus) -> Option<SessionLogger> {
        // Nothing of a one-time connect is kept, its output neither.
        if spec.is_one_time() || !self.log.wanted(spec.terminal.logging) {
            return None;
        }
        let directory = self.log.directory.clone()?;
        let mut config = SessionLogConfig {
            enabled: true,
            directory,
            ..SessionLogConfig::default()
        };
        let context = spec.title_context();
        let meta = SessionMetadata {
            session: spec.title.clone(),
            host: spec
                .host_port()
                .map_or_else(|| spec.endpoint(), |(host, _)| host.to_owned()),
            protocol: context.protocol.to_owned(),
            folder: context.folder.unwrap_or_default(),
            user: context.user.unwrap_or_default(),
            port: context.port,
            utc_offset_seconds: LocalTime::utc_offset_seconds(),
        };
        if let Some(format) = &self.log.name_format {
            match resolve_file_name(format, &meta, SystemTime::now()) {
                Ok(_) => config.filename_template.clone_from(format),
                Err(err) => {
                    tracing::warn!(error = %err, "the session log file name format is unusable, using the default");
                }
            }
        }
        #[cfg(not(test))]
        let started = SessionLogger::start(&config, &meta, self.log.policy);
        #[cfg(test)]
        let started = match &self.log_disk {
            Some(disk) => disk.start(&config, &meta, self.log.policy),
            None => SessionLogger::start(&config, &meta, self.log.policy),
        };
        match started {
            Ok(logger) => Some(logger),
            Err(err) => {
                status.warn(Warning::SessionLog {
                    error: err.to_string(),
                });
                None
            }
        }
    }

    /// Starts a connection for the tab's spec (first connect or reconnect).
    fn start(&mut self, tab: TabId, windows: &mut WindowModes) -> Effects {
        let (cols, rows) = windows
            .terminal_mut(tab)
            .map(|terminal| {
                let (rows, cols) = terminal.grid_size();
                (clamp_u16(cols), clamp_u16(rows))
            })
            .unwrap_or((80, 24));
        let Some(entry) = self.entries.get_mut(&tab) else {
            return Effects::none();
        };
        entry.stop();
        entry.status.clear_policy_tightened();
        entry.generation += 1;
        let generation = entry.generation;
        let Some(connector) = self.connector.as_ref() else {
            entry
                .connection
                .not_started(strings::SESSION_NOT_AVAILABLE.to_owned());
            return Effects::none();
        };
        if tokio::runtime::Handle::try_current().is_err() {
            entry
                .connection
                .not_started(strings::SESSION_NO_RUNTIME.to_owned());
            return Effects::none();
        }
        let launch = match connector.launch(tab, &entry.spec, cols, rows) {
            Ok(launch) => launch,
            Err(detail) => {
                entry.connection.not_started(detail);
                return Effects::none();
            }
        };
        for warning in launch.warnings {
            entry.status.warn(warning);
        }
        entry.serial = launch.serial.clone();
        let receiver = entry.input.attach();
        let (pump, events) = Pump::spawn(launch.sources, receiver, self.tracker.as_ref());
        let (driver, forward_events) = launch
            .forwards
            .map(|forwards| forwards.spawn(self.tracker.as_ref().map(LiveTracker::guard)))
            .unzip();
        entry.live = Some(Live {
            pump,
            errors: launch.errors,
            ssh_client: launch.ssh_client,
            ssh_probe: launch.ssh_probe,
            shell_exit: launch.shell_exit,
            forwards: driver,
            exec: None,
        });
        if let Some(logger) = &entry.logger {
            logger.begin_connection();
        }
        self.deliver(tab, generation, events, forward_events)
    }

    /// The tasks that bring the pump and port forward events of `tab`'s connection number
    /// `generation` back as messages.
    fn deliver(
        &mut self,
        tab: TabId,
        generation: u64,
        events: mpsc::Receiver<PumpEvent>,
        forward_events: Option<mpsc::Receiver<ForwardEvent>>,
    ) -> Effects {
        #[cfg(test)]
        if let Some(collected) = &mut self.collected {
            collected.push((tab, generation, events));
            self.collected_forwards
                .extend(forward_events.map(|rx| (tab, generation, rx)));
            return Effects::none();
        }
        let pump = Task::run(receiver_stream(events), move |event| Message::Pump {
            tab,
            generation,
            event,
        });
        let forwards = forward_events.map_or_else(Task::none, |events| {
            Task::run(receiver_stream(events), move |event| Message::Forwards {
                tab,
                generation,
                event,
            })
        });
        Effects::task(Task::batch([pump, forwards]))
    }

    /// Tests: keep pump receivers for [`take_ready_pump_events`](Self::take_ready_pump_events)
    /// instead of iced tasks.
    #[cfg(test)]
    pub fn collect_pumps(&mut self) {
        self.collected = Some(Vec::new());
    }

    /// Tests: every pump event that is ready now, as messages; drops finished receivers.
    #[cfg(test)]
    pub fn take_ready_pump_events(&mut self) -> Vec<Message> {
        let mut messages = Vec::new();
        if let Some(collected) = &mut self.collected {
            collected.retain_mut(|(tab, generation, rx)| {
                loop {
                    match rx.try_recv() {
                        Ok(event) => messages.push(Message::Pump {
                            tab: *tab,
                            generation: *generation,
                            event,
                        }),
                        Err(mpsc::error::TryRecvError::Empty) => break true,
                        Err(mpsc::error::TryRecvError::Disconnected) => break false,
                    }
                }
            });
        }
        self.collected_forwards.retain_mut(|(tab, generation, rx)| {
            loop {
                match rx.try_recv() {
                    Ok(event) => messages.push(Message::Forwards {
                        tab: *tab,
                        generation: *generation,
                        event,
                    }),
                    Err(mpsc::error::TryRecvError::Empty) => break true,
                    Err(mpsc::error::TryRecvError::Disconnected) => break false,
                }
            }
        });
        self.collected_logs.retain_mut(|(tab, rx)| {
            loop {
                match rx.try_recv() {
                    Ok(()) => messages.push(Message::LogChanged { tab: *tab }),
                    Err(mpsc::error::TryRecvError::Empty) => break true,
                    Err(mpsc::error::TryRecvError::Disconnected) => break false,
                }
            }
        });
        // Stands in for the `Message::Drain` tasks, which the test harness does not run.
        messages.extend(
            self.entries
                .iter()
                .filter(|(_, entry)| !entry.backlog.is_empty())
                .map(|(tab, _)| Message::Drain { tab: *tab }),
        );
        messages
    }

    /// Starts a new connection for a disconnected (or live) tab. A tab of a saved session reads
    /// the session again first, so edits made since the tab opened apply; a quick tab keeps its
    /// spec, and so does a tab whose session was deleted, with a notice.
    pub fn reconnect(
        &mut self,
        tab: TabId,
        effective: &EffectiveSettings,
        locked: &LockedFields,
        windows: &mut WindowModes,
    ) -> Effects {
        if self.read_saved_again(tab, effective, locked) {
            self.restart(tab, effective, windows)
        } else {
            Effects::none()
        }
    }

    /// Starts a new connection for the tab with the spec it has, in the colors and with the
    /// highlight rules its profiles hold now. With `clear_scrollback_on_reconnect` on, the
    /// terminal's history and the output still waiting to be parsed are dropped first.
    pub(super) fn restart(
        &mut self,
        tab: TabId,
        effective: &EffectiveSettings,
        windows: &mut WindowModes,
    ) -> Effects {
        if effective.clear_scrollback_on_reconnect {
            self.clear_scrollback(tab, windows);
        }
        self.apply_title_rule(tab, windows);
        if let Some(entry) = self.entries.get(&tab)
            && let Some(terminal) = windows.terminal_mut(tab)
        {
            self.apply_profiles(
                terminal,
                &entry.spec.terminal,
                entry.spec.profile_protocol(),
            );
        }
        let Some(entry) = self.entries.get_mut(&tab) else {
            return Effects::none();
        };
        entry.connection.reconnect();
        self.start(tab, windows)
    }

    /// Drops the tab's scrollback history (the visible screen stays) and the output of an earlier
    /// connection that is not parsed yet, so it is not added after the clear.
    pub(super) fn clear_scrollback(&mut self, tab: TabId, windows: &mut WindowModes) {
        if let Some(entry) = self.entries.get_mut(&tab) {
            entry.note_unlogged();
            for generation in entry.backlog.clear() {
                if generation == entry.generation
                    && let Some(live) = &entry.live
                {
                    live.pump.consumed();
                }
            }
        }
        if let Some(terminal) = windows.terminal_mut(tab) {
            terminal.clear_scrollback();
        }
    }

    /// Gives the tab of a saved session the spec the store holds now. False when the session
    /// cannot be connected any more, after a notice says why; true when the tab connects, with
    /// the new spec or, for a quick tab or a deleted session, the one it has.
    pub(super) fn read_saved_again(
        &mut self,
        tab: TabId,
        effective: &EffectiveSettings,
        locked: &LockedFields,
    ) -> bool {
        let Some(current) = self.entries.get(&tab).map(|entry| entry.spec.clone()) else {
            return false;
        };
        let Some(spec) = self.spec_again(&current, effective, locked) else {
            return false;
        };
        if let Err(error) = spec.allowed_by(effective) {
            self.prompts.notice(strings::spec_error(&error));
            return false;
        }
        if let Some(entry) = self.entries.get_mut(&tab) {
            if entry.status.endpoint() != spec.endpoint()
                || entry.status.route() != spec.route().as_deref()
            {
                entry.status = SessionStatus::new(spec.protocol(), spec.endpoint());
                entry.status.set_route(spec.route());
            }
            entry.spec = spec;
        }
        true
    }

    /// The spec a reconnect of a tab that connected with `current` uses: a saved session as the
    /// store holds it now, `current` itself for a deleted session (after a notice), and for a
    /// quick tab `current` with the terminal settings the protocol's default profile gives now.
    /// A one-time connect keeps `current` as it is, with the protocol and credential chosen.
    /// It never asks for a username again: the name `current` connected with stands in for the
    /// prompt. `None` when the session cannot be connected any more, after a notice says why.
    pub fn spec_again(
        &mut self,
        current: &ConnectSpec,
        effective: &EffectiveSettings,
        locked: &LockedFields,
    ) -> Option<ConnectSpec> {
        if current.is_one_time() {
            return Some(current.clone());
        }
        let SessionKey::Saved(id) = current.key else {
            let mut spec = current.clone();
            let profiles = self.protocol_profiles(effective, locked);
            if let Some(terminal) = current.key.terminal(None, &profiles) {
                spec.terminal = terminal;
            }
            return Some(spec);
        };
        let spec = match self.saved_spec(id, effective, locked) {
            Ok(spec) => spec,
            Err(SpecError::NotFound) => {
                // Without a data directory there is no store to have lost the session from.
                if self.data_dir.is_some() {
                    self.prompts
                        .notice(strings::TAB_MENU_SESSION_GONE.to_owned());
                }
                return Some(current.clone());
            }
            Err(error) => {
                self.prompts.notice(strings::spec_error(&error));
                return None;
            }
        };
        // A terminal tab whose session became a file session cannot open a shell to it; its
        // file-manager tab opens from the session list.
        if current.files.is_none() && spec.files.is_some() {
            self.prompts
                .notice(strings::TAB_MENU_SESSION_NOW_FILES.to_owned());
            return None;
        }
        let mut spec = spec
            .with_forward_policy(forward_policy::forward_policy(effective))
            .with_forwarding_gate(&effective.ssh_forwarding_gate);
        spec.unattended = current.unattended;
        Some(
            match (self.resolve_username(spec, true), current.username()) {
                (Resolution::Ready(spec), _) => spec,
                (Resolution::AskUnlock(spec, _) | Resolution::Prompt(spec, _), Some(name)) => {
                    spec.with_username(name)
                }
                (Resolution::AskUnlock(..) | Resolution::Prompt(..), None) => current.clone(),
            },
        )
    }
}
