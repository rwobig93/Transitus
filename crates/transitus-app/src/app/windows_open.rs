//! The dialog windows: opening each one or bringing it forward, finding, focusing and closing
//! windows, and keeping each window and its state in step.

use super::*;

impl App {
    /// Keeps the profile editors and their window together: the window closes once the editors
    /// are, and a window that went away takes the editors with it. Either way bars or
    /// assignments may have changed, so the button bar panel reads them again.
    pub(super) fn sync_profiles_window(&mut self) -> Task<Message> {
        let close = match (self.profile_editors.is_open(), self.profiles_window()) {
            (false, Some(window)) => self.close(window),
            (true, None) => {
                self.profile_editors.close();
                Task::none()
            }
            _ => return Task::none(),
        };
        let reload = self.route(Message::ButtonBar(button_bar_panel::Message::Reload));
        Task::batch([close, reload])
    }

    /// Keeps the credential manager and its window together: the window closes once the manager
    /// is (a lock closes it from anywhere), and a window the OS closed takes the manager with
    /// it.
    pub(super) fn sync_credentials_window(&mut self) -> Task<Message> {
        match (
            self.session_lock.is_manager_open(),
            self.credentials_window(),
        ) {
            (false, Some(window)) => self.close(window),
            (true, None) => {
                self.session_lock.close_manager();
                self.refresh_editor_credentials();
                Task::none()
            }
            _ => Task::none(),
        }
    }

    /// Opens the properties window of the saved session `session`, or focuses the one already
    /// open for it. The session tree's Edit and a tab's Properties both come here.
    pub fn open_session_properties(&mut self, session: SessionId) -> Task<Message> {
        // A window the OS closed behind the app's back must not keep its editor.
        let windows = &self.windows;
        self.session_editors
            .retain_open(|window| windows.role(window) == Some(WindowRole::SessionProperties));
        match self.session_editors.window_for(session) {
            Some(window) => self.focus(window),
            None => self.open_properties_window(session_editor::Target::Edit(session), None),
        }
    }

    /// Opens the bulk properties window of the saved sessions `sessions`, or focuses the one
    /// already open for exactly that selection. `folders` is how many selected folders they came
    /// from, 0 when the sessions were selected themselves.
    pub(super) fn open_bulk_properties(
        &mut self,
        sessions: &[SessionId],
        folders: usize,
    ) -> Task<Message> {
        // A window the OS closed behind the app's back must not keep its editor.
        let windows = &self.windows;
        self.bulk_editors
            .retain_open(|window| windows.role(window) == Some(WindowRole::BulkProperties));
        if let Some(window) = self.bulk_editors.window_for(sessions) {
            return self.focus(window);
        }
        // The vault is listed with the editor's data, off the UI thread.
        let credentials = session_editor::Credentials::Read(self.session_lock.credential_reader());
        let (policy, index) = self.session_editor_inputs();
        self.bulk_editors
            .set_pkcs11_module(self.settings.effective().pkcs11_module_path.clone());
        let (window, open) = self.open_child(ChildKind::BulkProperties);
        let load = self
            .bulk_editors
            .open(window, sessions, credentials, policy, index)
            .map(move |message| Message::BulkProperties(window, message));
        self.bulk_editors.set_folders(window, folders);
        // The editor's first focus request has to find the window's widgets.
        open.chain(load)
    }

    /// Opens a new session properties window with an editor for `target`, on behalf of tab
    /// `origin` when there is one.
    pub(super) fn open_properties_window(
        &mut self,
        target: session_editor::Target,
        origin: Option<TabId>,
    ) -> Task<Message> {
        tracing::debug!("session properties requested");
        // The vault is listed with the editor's data, off the UI thread.
        let credentials = session_editor::Credentials::Read(self.session_lock.credential_reader());
        let (policy, index) = (self.session_field_policy(), self.session_index());
        self.session_editors
            .set_pkcs11_module(self.settings.effective().pkcs11_module_path.clone());
        let offer = self.scoped_script_offer();
        self.session_editors.set_scripts(offer);
        let (window, open) = self.open_child(ChildKind::SessionProperties);
        let load = self
            .session_editors
            .open(window, target, origin, credentials, policy, index)
            .map(move |message| Message::SessionProperties(window, message));
        // The data loads while the window opens, but the editor's first focus request has to
        // find the window's widgets: it waits for Shown.
        let shown = open.chain(Task::done(Message::SessionProperties(
            window,
            session_editor::Message::Shown,
        )));
        Task::batch([shown, load])
    }

    /// Opens a file viewer window for the file of `request`. Every request opens a window of its
    /// own, so one file can be viewed twice.
    pub(super) fn open_viewer(&mut self, request: ViewerRequest) -> Task<Message> {
        let (window, open) = self.open_child(ChildKind::FileViewer);
        let load = self
            .viewers
            .open(window, request)
            .map(move |message| Message::Viewer(window, message));
        open.chain(load)
    }

    /// The window showing a failure of `tab`, unless it is closing.
    fn failure_detail_window(&self, tab: TabId) -> Option<window::Id> {
        self.windows
            .registry()
            .first_open(self.failure_details.windows_for(tab))
    }

    /// Opens the window with the whole failure of `tab`, or brings it forward when one is open.
    pub(super) fn open_failure_detail(
        &mut self,
        tab: TabId,
        report: FailureReport,
    ) -> Task<Message> {
        let found = self.find_tab(tab);
        let origin = Origin::new(
            found.map_or("", workspace::Tab::title),
            found.and_then(workspace::Tab::session_context),
        );
        let detail = FailureDetail::new(tab, origin, report, SystemTime::now());
        if let Some(window) = self.failure_detail_window(tab) {
            self.failure_details.show(window, detail);
            return self.focus(window);
        }
        let (window, open) = self.open_child(ChildKind::FailureDetail);
        self.failure_details.open(window, detail);
        open
    }

    /// Opens the details window of `tab`, or brings it forward when one is open; only a tab with
    /// details has one.
    pub(super) fn open_session_details(&mut self, tab: TabId) -> Task<Message> {
        if let Some(window) = self.session_details_window(tab) {
            return self.focus(window);
        }
        if self.session_details_of(tab).is_none() {
            return Task::none();
        }
        let (window, open) = self.open_child(ChildKind::SessionDetails);
        self.session_detail_windows.open(window, tab);
        self.sync_session_detail_texts();
        open
    }

    /// Shows the current details of each tab in its details window.
    fn sync_session_detail_texts(&mut self) {
        let shown: Vec<_> = self
            .session_detail_windows
            .windows()
            .filter_map(|(window, tab)| Some((window, self.session_details_of(tab)?)))
            .collect();
        for (window, details) in shown {
            self.session_detail_windows.sync(window, &details);
        }
    }

    /// The live details window of `tab`, unless it is closing.
    fn session_details_window(&self, tab: TabId) -> Option<window::Id> {
        self.windows
            .registry()
            .first_open(self.session_detail_windows.windows_for(tab))
    }

    /// Carries out what a details window asks for.
    pub(super) fn update_session_details(
        &mut self,
        window: window::Id,
        message: session_details_window::Message,
    ) -> Task<Message> {
        match message {
            session_details_window::Message::Close => {
                if self.windows.role(window) == Some(WindowRole::SessionDetails) {
                    return self.close(window);
                }
                Task::none()
            }
            session_details_window::Message::Forwards => self
                .session_detail_windows
                .tab(window)
                .map_or_else(Task::none, |tab| self.open_live_forwards(tab)),
            text_message => self
                .session_detail_windows
                .update(window, text_message)
                .map(move |message| Message::SessionDetails(window, message)),
        }
    }

    /// Shows the live details in the details windows and closes the window of a tab that is gone
    /// or has no details any more.
    pub(super) fn sync_session_detail_windows(&mut self) -> Task<Message> {
        self.sync_session_detail_texts();
        let gone: Vec<window::Id> = self
            .session_detail_windows
            .windows()
            .filter(|&(_, tab)| {
                self.windows.find_tab(tab).is_none() || self.session_details_of(tab).is_none()
            })
            .map(|(window, _)| window)
            .collect();
        self.close_windows(gone)
    }

    /// Whether the forwards window of `tab` can be opened: its SSH connection is up.
    pub(super) fn offers_live_forwards(&self, tab: TabId) -> bool {
        self.sessions.is_connected(tab) && self.sessions.forward_control(tab).is_some()
    }

    /// The live warnings window of `tab`, unless it is closing.
    fn session_warnings_window(&self, tab: TabId) -> Option<window::Id> {
        self.windows
            .registry()
            .first_open(self.session_warning_windows.windows_for(tab))
    }

    /// Opens the warnings window of `tab`, or brings it forward when one is open.
    pub(super) fn open_session_warnings(&mut self, tab: TabId) -> Task<Message> {
        if let Some(window) = self.session_warnings_window(tab) {
            return self.focus(window);
        }
        if self.session_warnings_of(tab).is_empty() {
            return Task::none();
        }
        let (window, open) = self.open_child(ChildKind::SessionWarnings);
        self.session_warning_windows.open(window, tab);
        open
    }

    /// Closes the warnings window of a tab that is gone or has no warnings left.
    pub(super) fn sync_session_warning_windows(&mut self) -> Task<Message> {
        let gone: Vec<window::Id> = self
            .session_warning_windows
            .windows()
            .filter(|&(_, tab)| {
                self.windows.find_tab(tab).is_none() || self.session_warnings_of(tab).is_empty()
            })
            .map(|(window, _)| window)
            .collect();
        self.close_windows(gone)
    }

    /// The live forwards window of `tab`, unless it is closing.
    fn live_forwards_window(&self, tab: TabId) -> Option<window::Id> {
        self.windows
            .registry()
            .first_open(self.live_forward_windows.windows_for(tab))
    }

    /// Opens the forwards window of `tab`, or brings it forward when one is open; only a tab
    /// whose SSH connection is up has one.
    fn open_live_forwards(&mut self, tab: TabId) -> Task<Message> {
        if let Some(window) = self.live_forwards_window(tab) {
            return self.focus(window);
        }
        if !self.offers_live_forwards(tab) {
            return Task::none();
        }
        let (window, open) = self.open_child(ChildKind::LiveForwards);
        self.live_forward_windows.open(window, tab);
        open
    }

    /// Carries out what a forwards window asks for; the session answers later and the answer
    /// goes back to the window.
    pub(super) fn update_live_forwards(
        &mut self,
        window: window::Id,
        message: live_forwards::Message,
    ) -> Task<Message> {
        let gate = self.settings.effective().ssh_forwarding_gate;
        let Some(shown) = self.live_forward_windows.get_mut(window) else {
            return Task::none();
        };
        let tab = shown.tab();
        let reply = move |message| Message::LiveForwards(window, message);
        match shown.update(message, gate) {
            live_forwards::Action::None => Task::none(),
            live_forwards::Action::Close => self.close(window),
            live_forwards::Action::Add(spec) => match self.sessions.add_forward(tab, spec) {
                Ok(answer) => Task::perform(
                    async move {
                        answer
                            .await
                            .unwrap_or_else(|_| {
                                Err(strings::SESSION_FORWARD_NOT_CONNECTED.to_owned())
                            })
                            .map(drop)
                    },
                    move |result| reply(live_forwards::Message::Added(result)),
                ),
                Err(error) => {
                    self.live_forward_result(window, live_forwards::Message::Added(Err(error)))
                }
            },
            live_forwards::Action::Stop(key) => match self.sessions.remove_forward(tab, key) {
                Ok(answer) => Task::perform(
                    async move {
                        answer.await.unwrap_or_else(|_| {
                            Err(strings::SESSION_FORWARD_NOT_CONNECTED.to_owned())
                        })
                    },
                    move |result| reply(live_forwards::Message::Stopped(result)),
                ),
                Err(error) => {
                    self.live_forward_result(window, live_forwards::Message::Stopped(Err(error)))
                }
            },
        }
    }

    /// Hands the window an outcome that is already known.
    fn live_forward_result(
        &mut self,
        window: window::Id,
        message: live_forwards::Message,
    ) -> Task<Message> {
        let gate = self.settings.effective().ssh_forwarding_gate;
        if let Some(shown) = self.live_forward_windows.get_mut(window) {
            shown.update(message, gate);
        }
        Task::none()
    }

    /// Closes the forwards window of a tab that is gone or no longer connected.
    pub(super) fn sync_live_forward_windows(&mut self) -> Task<Message> {
        let gone: Vec<window::Id> = self
            .live_forward_windows
            .windows()
            .filter(|&(_, tab)| {
                self.windows.find_tab(tab).is_none() || !self.sessions.is_connected(tab)
            })
            .map(|(window, _)| window)
            .collect();
        self.close_windows(gone)
    }

    /// Opens the properties window of library script `name`, or brings it forward when one is
    /// open. A script the panel does not list opens nothing.
    pub(super) fn open_script_properties(&mut self, name: String) -> Task<Message> {
        let Some(details) = self.scripts_panel().and_then(|panel| panel.details(&name)) else {
            return Task::none();
        };
        let mut schedule = self
            .automation
            .schedule_context(details.caps.identity.as_ref());
        if let Some(tree) = self.panels.host::<SessionTree>(&SessionTree::panel_id()) {
            schedule.scopes = script_windows::schedule::ScopeChoice::list(
                &tree.folder_paths(),
                tree.session_index()
                    .unwrap_or_default()
                    .into_iter()
                    .map(|info| (info.id, info.name)),
            );
        }
        let window = PropertiesWindow::new(name.clone(), details)
            .with_schedule(schedule)
            .with_scope_names(self.script_scope_names())
            .with_store(self.automation.settings_store())
            .with_secrets(self.automation.secret_vault());
        let shown = ScriptWindow::Properties(Box::new(window));
        self.open_script_window(
            Subject::Script(name),
            ChildKind::ScriptProperties,
            shown,
            Focus::Take,
        )
    }

    /// Opens the window that edits several scripts at once, or brings it forward when open. The
    /// scripts are those the Scripts panel lists now.
    pub(super) fn open_script_bulk(&mut self) -> Task<Message> {
        let Some(scripts) = self.scripts_panel().map(ScriptsPanel::all_details) else {
            return Task::none();
        };
        let window = BulkWindow::new(scripts)
            .with_store(self.automation.bulk_store())
            .with_secrets(self.automation.secret_vault());
        self.open_script_window(
            Subject::Bulk,
            ChildKind::ScriptBulk,
            ScriptWindow::Bulk(Box::new(window)),
            Focus::Take,
        )
    }

    /// The saved sessions and protocol profiles a script's defaults can be scoped to; unknown
    /// while the session tree or the data directory is not available.
    fn script_scope_names(&self) -> script_windows::properties::ScopeNames {
        let sessions = self
            .panels
            .host::<SessionTree>(&SessionTree::panel_id())
            .and_then(SessionTree::session_index);
        let profiles = self
            .sessions
            .data_dir()
            .map(session_editor::ProtocolProfileInfo::read);
        let (Some(sessions), Some(profiles)) = (sessions, profiles) else {
            return script_windows::properties::ScopeNames::default();
        };
        script_windows::properties::ScopeNames::new(
            sessions
                .into_iter()
                .map(|info| (info.id, info.name))
                .collect(),
            profiles
                .into_iter()
                .map(|info| {
                    let name = format!(
                        "{} - {}",
                        strings::profile_protocol_label(info.protocol),
                        info.profile.name
                    );
                    (info.profile.id, name)
                })
                .collect(),
        )
    }

    /// Opens the result window of run `id`, or brings it forward when one is open. A run the
    /// panel does not list opens nothing.
    pub(super) fn open_script_run(&mut self, id: RunId) -> Task<Message> {
        self.show_script_run(id, Focus::Take)
    }

    /// Opens the result window of the run `id` that just ended without keeping the keyboard: a
    /// window already open is only updated, a new one hands focus back to the window that had it.
    pub(super) fn open_script_run_keeping_focus(&mut self, id: RunId) -> Task<Message> {
        self.show_script_run(id, Focus::Keep)
    }

    fn show_script_run(&mut self, id: RunId, focus: Focus) -> Task<Message> {
        if self
            .scripts_panel()
            .and_then(|panel| panel.run(id))
            .is_none()
        {
            return Task::none();
        }
        self.open_script_window(
            Subject::Run(id),
            ChildKind::ScriptRun,
            ScriptWindow::Run(Box::new(RunWindow::new(id))),
            focus,
        )
    }

    fn open_script_window(
        &mut self,
        subject: Subject,
        kind: ChildKind,
        shown: ScriptWindow,
        focus: Focus,
    ) -> Task<Message> {
        let existing = self
            .windows
            .registry()
            .first_open(self.script_windows.windows_for(&subject));
        if let Some(window) = existing {
            self.script_windows.show(window, shown);
            return match focus {
                Focus::Take => self.focus(window),
                Focus::Keep => Task::none(),
            };
        }
        let (window, open) = match focus {
            Focus::Take => self.open_child(kind),
            Focus::Keep => {
                let (window, open) = self.windows.open_child_returning_focus(kind);
                (window, open.map(Message::Windows))
            }
        };
        self.script_windows.open(window, shown);
        open
    }

    /// Opens a dialog window of `kind`: centered over the main window at the size last used
    /// for its kind (`child_window`). The only way dialog windows open.
    pub(super) fn open_child(&mut self, kind: ChildKind) -> (window::Id, Task<Message>) {
        let (window, open) = self.windows.open_child(kind);
        (window, open.map(Message::Windows))
    }

    /// The settings window, unless it is closing.
    pub(super) fn settings_window(&self) -> Option<window::Id> {
        self.open_window_of(WindowRole::Settings)
    }

    /// Opens the settings window, or focuses it when it is already open. The OS or the title
    /// bar closes it directly, so it does not ask first.
    pub(super) fn open_settings(&mut self) -> Task<Message> {
        if let Some(window) = self.settings_window() {
            return self.focus(window);
        }
        self.settings.sync_updates(&self.updates);
        self.settings
            .set_credentials(self.session_lock.credential_names());
        if let (Some(interface), Some(terminal)) = (
            Fonts::shared().installed_families(false),
            Fonts::shared().installed_families(true),
        ) {
            self.settings.set_font_families(interface, terminal);
        }
        self.sync_settings_panels();
        self.open_child(ChildKind::Settings).1
    }

    /// [`open_settings`](Self::open_settings) showing the section that holds `row`, scrolled to
    /// the row with its control focused.
    pub(super) fn open_settings_at(&mut self, row: settings_screen::RowId) -> Task<Message> {
        self.settings.reveal(row);
        // The page that shows the row is drawn after this update; the operations wait one hop.
        let show = Task::future(async {}).then(move |()| SettingsModel::show_row(row));
        Task::batch([self.open_settings(), show])
    }

    /// The first window of `role` that is not closing.
    pub(super) fn open_window_of(&self, role: WindowRole) -> Option<window::Id> {
        let registry = self.windows.registry();
        registry.first_open(registry.ids_with_role(role))
    }

    /// The keyboard shortcuts window, when one is open.
    pub(super) fn keymaps_window(&self) -> Option<window::Id> {
        self.open_window_of(WindowRole::Keymaps)
    }

    /// Closes the keyboard shortcuts window when it is open, otherwise opens it.
    pub(super) fn toggle_keymaps(&mut self) -> Task<Message> {
        match self.keymaps_window() {
            Some(window) => self.close(window),
            None => {
                self.keymaps_filter.clear();
                let open = self.open_child(ChildKind::Keymaps).1;
                Task::batch([open, crate::dialogs::keymaps::focus_search()])
            }
        }
    }

    /// Opens the send text options window for the button the profile editors named, or focuses
    /// the open one (which then inserts into that button).
    pub(super) fn open_send_options(&mut self) -> Task<Message> {
        if let Some(window) = self.open_window_of(WindowRole::SendOptions) {
            return self.focus(window);
        }
        self.open_child(ChildKind::SendOptions).1
    }

    /// Keeps the send text options window and its button together: the window closes once the
    /// button, its bar or the button bar tab is gone, and a window that went away forgets the
    /// button.
    pub(super) fn sync_send_options_window(&mut self) -> Task<Message> {
        let window = self.open_window_of(WindowRole::SendOptions);
        match (self.profile_editors.options_target_name(), window) {
            (None, Some(window)) => self.close(window),
            (Some(_), None) => {
                self.profile_editors.clear_options_target();
                Task::none()
            }
            _ => Task::none(),
        }
    }

    /// Opens the session log file name help window, or focuses it when it is already open.
    pub(super) fn open_log_format_help(&mut self) -> Task<Message> {
        if let Some(window) = self.open_window_of(WindowRole::LogFormatHelp) {
            return self.focus(window);
        }
        self.open_child(ChildKind::LogFormatHelp).1
    }

    /// The profile editors window, unless it is closing.
    pub(super) fn profiles_window(&self) -> Option<window::Id> {
        self.open_window_of(WindowRole::Profiles)
    }

    /// Opens the button bar editor on `bar`. An editor open on another tab with unsaved changes
    /// asks first and, once they are discarded, shows the tab with the bar chosen.
    pub(super) fn edit_button_bar(
        &mut self,
        bar: transitus_core::model::ButtonBarId,
    ) -> Task<Message> {
        self.route(Message::ProfileEditors(profile_editors::Message::EditBar(
            bar,
        )))
    }

    /// The theme editor window, unless it is closing.
    pub(super) fn theme_editor_window(&self) -> Option<window::Id> {
        self.open_window_of(WindowRole::ThemeEditor)
    }

    /// Opens the theme editor on the custom theme `id`, or on a new theme that starts as a copy
    /// of the theme in use. When the editor is already open its window comes forward instead; a
    /// request for another theme then asks first if there are unsaved edits.
    pub(super) fn open_theme_editor(&mut self, id: Option<&str>) -> Task<Message> {
        let subject = match id {
            None => theme_editor::Subject::New {
                base: self.active_theme().spec(),
            },
            Some(id) => match self
                .themes
                .get(id)
                .and_then(|theme| Some((theme.spec(), theme.path.clone()?)))
            {
                Some((spec, path)) => theme_editor::Subject::Edit { spec, path },
                None => return Task::none(),
            },
        };
        let can_use = !self.settings.locked().theme;
        let window = self.theme_editor_window();
        let task = self
            .theme_editors
            .show(subject, can_use)
            .map(Message::ThemeEditor);
        match window {
            Some(window) => Task::batch([self.focus(window), task]),
            // The first focus request has to find the window's widgets.
            None => self.open_child(ChildKind::ThemeEditor).1.chain(task),
        }
    }

    /// Keeps the theme editor and its window together: the window closes once the editor is,
    /// and a window that went away takes the editor with it.
    pub(super) fn sync_theme_editor_window(&mut self) -> Task<Message> {
        match (self.theme_editors.is_open(), self.theme_editor_window()) {
            (false, Some(window)) => self.close(window),
            (true, None) => {
                self.theme_editors.close();
                Task::none()
            }
            _ => Task::none(),
        }
    }

    /// The update window, unless it is closing.
    pub(super) fn update_window(&self) -> Option<window::Id> {
        self.open_window_of(WindowRole::Update)
    }

    /// Opens the update window on what the update needs now (the status bar notice and Settings'
    /// Update now), or brings it forward when it is open. Nothing opens while there is nothing
    /// to show.
    pub(super) fn open_update_window(&mut self) -> Task<Message> {
        let task = self
            .updates
            .update(updates::Message::Open, &self.windows)
            .map(Message::Updates);
        if !self.updates.window_open() {
            return task;
        }
        match self.update_window() {
            Some(window) => Task::batch([self.focus(window), task]),
            // The first focus request has to find the window's widgets.
            None => self.open_child(ChildKind::Update).1.chain(task),
        }
    }

    /// Keeps the update window and the update UI together: the window closes once the update
    /// has nothing left to show or the user closed it, and a window the OS closed closes the UI.
    pub(super) fn sync_update_window(&mut self) -> Task<Message> {
        match (self.updates.window_open(), self.update_window()) {
            (false, Some(window)) => self.close(window),
            (true, None) => self.updates.window_closed().map(Message::Updates),
            _ => Task::none(),
        }
    }

    /// The credential manager window, unless it is closing.
    pub(super) fn credentials_window(&self) -> Option<window::Id> {
        self.open_window_of(WindowRole::Credentials)
    }

    /// Opens the credential manager window, or focuses it when it is already open. A locked
    /// vault or none asks first (unlock or "Create vault", drawn on the main window, which comes
    /// forward); the window opens once the vault is unlocked.
    pub(super) fn open_vault_manager(&mut self) -> Task<Message> {
        self.session_lock.set_script_offers(
            self.automation.script_names(),
            self.automation.script_identities(),
        );
        match self.session_lock.open_manager() {
            ManagerOpening::Manager(task) => {
                let task = task.map(Message::VaultManager);
                match self.credentials_window() {
                    Some(window) => self.focus(window),
                    // The list's first focus request has to find the window's widgets.
                    None => self.open_child(ChildKind::Credentials).1.chain(task),
                }
            }
            ManagerOpening::Unlock(task) => self.on_main_window(task.map(Message::VaultUnlock)),
            ManagerOpening::Setup(task) => self.on_main_window(task.map(Message::VaultSetup)),
            ManagerOpening::Unopened(notice) => {
                self.sessions.notify(notice);
                self.on_main_window(Task::none())
            }
        }
    }

    /// Brings `window` forward.
    pub(super) fn focus(&self, window: window::Id) -> Task<Message> {
        self.windows.focus_window(window).map(Message::Windows)
    }

    /// Closes `window`.
    pub(super) fn close(&mut self, window: window::Id) -> Task<Message> {
        self.windows.close_window(window).map(Message::Windows)
    }

    /// Closes every window in `windows`.
    fn close_windows(&mut self, windows: impl IntoIterator<Item = window::Id>) -> Task<Message> {
        Task::batch(windows.into_iter().map(|window| self.close(window)))
    }

    /// `task` after the main window has come forward.
    pub(super) fn on_main_window(&mut self, task: Task<Message>) -> Task<Message> {
        let main = self.windows.main_window();
        self.focus(main).chain(task)
    }

    /// The import and export window, unless it is closing.
    pub(super) fn import_export_window(&self) -> Option<window::Id> {
        self.open_window_of(WindowRole::ImportExport)
    }

    /// Opens the import and export window in `direction`; an open one comes forward and switches
    /// to it (unless its current mode is busy).
    pub(super) fn open_import_export(
        &mut self,
        direction: import_export::Direction,
    ) -> Task<Message> {
        let window = self.import_export_window();
        let vault = self.session_lock.state();
        let sync = self
            .import_export
            .set_vault(vault, self.session_lock.vault())
            .map(Message::ImportExport);
        let Some(task) = self.import_export.show(direction) else {
            return sync;
        };
        let task = Task::batch([sync, task.map(Message::ImportExport)]);
        match window {
            Some(window) => Task::batch([self.focus(window), task]),
            // The first focus request has to find the window's widgets.
            None => self.open_child(ChildKind::ImportExport).1.chain(task),
        }
    }

    /// Keeps the import and export window and its state together (the window closes once the
    /// state is gone, and a window that went away takes the state with it) and hands the open
    /// window the vault's state.
    pub(super) fn sync_import_export_window(&mut self) -> Task<Message> {
        match (self.import_export.is_open(), self.import_export_window()) {
            (false, Some(window)) => self.close(window),
            (true, None) => {
                self.import_export.close();
                Task::none()
            }
            (true, Some(_)) => self
                .import_export
                .set_vault(self.session_lock.state(), self.session_lock.vault())
                .map(Message::ImportExport),
            (false, None) => Task::none(),
        }
    }
}
