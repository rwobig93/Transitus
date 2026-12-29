//! Message routing: [`App::route`] hands each [`Message`] to the module that owns it, one arm
//! per message family, and the `route_*` methods carry out a family's messages.

use super::*;

impl App {
    /// Hands `message` to the module that owns it. See the module docs for adding an arm.
    pub(super) fn route(&mut self, message: Message) -> Task<Message> {
        match message {
            Message::OpenSettings => self.open_settings(),
            Message::OpenViewMenu => {
                self.view_menu_by_chord = false;
                self.view_menu.open_on_content();
                Task::none()
            }
            Message::CloseViewMenu => self.close_view_menu(),
            Message::Settings(message) => self.route_settings(message),
            Message::SessionLock(message) => self.route_session_lock(message),
            Message::SourceUnlock(message) => self.route_source_unlock(message),
            Message::VaultUnlock(message) => self.route_vault_unlock(message),
            Message::VaultSetup(message) => self.route_vault_setup(message),
            Message::VaultManager(message) => self.route_vault_manager(message),
            Message::SessionProperties(window, message) => {
                self.route_session_properties(window, message)
            }
            Message::BulkProperties(window, message) => self.route_bulk_properties(window, message),
            Message::ImportExport(message) => self.route_import_export(message),
            Message::Panels(message) => self.route_panels(message),
            Message::Blur(cause) => self.route_blur(cause),
            Message::SessionTree(message) => self.route_session_tree(message),
            Message::FolderPicker(message) => self.route_folder_picker(message),
            Message::OneTimeDialog(message) => self.route_one_time_dialog(message),
            Message::SystemThemeMode(mode) => self.system_theme_mode_read(mode),
            Message::SystemMotion(motion) => {
                self.system_motion = motion;
                self.sessions
                    .set_reduced_motion(motion.is_reduced(), &mut self.windows);
                Task::none()
            }
            Message::ContrastTick => self.contrast_tick(),
            Message::SystemContrastRead(read) => {
                self.system_contrast_read(read);
                Task::none()
            }
            Message::GlowTick(now) => {
                self.glow.tick(now);
                Task::none()
            }
            Message::RenderHealthTick(now) => self.observe_render_health(now),
            Message::RelaunchAfterGpuLoss(reason) => self.relaunch_after_gpu_loss(reason),
            Message::Windows(message) => self.route_windows(message),
            Message::ProfileEditors(message) => self.route_profile_editors(message),
            Message::ThemeEditor(message) => self.route_theme_editor(message),
            Message::ViewerRequest(request) => self.open_viewer(request),
            // `update` moves the connect clocks on after every message.
            Message::ConnectTick => Task::none(),
            Message::ScriptsTick | Message::ExitTick => Task::none(),
            Message::ExitScriptsSkip => {
                self.automation.skip_exit();
                Task::none()
            }
            Message::Viewer(window, message) => self.route_viewer(window, message),
            Message::FailureDetail(window, message) => self.route_failure_detail(window, message),
            Message::ScriptWindow(window, message) => self.route_script_window(window, message),
            Message::OpenSessionWarnings(tab) => self.open_session_warnings(tab),
            Message::TriggerFailuresPillClicked => {
                self.trigger_failures.mark_read();
                self.open_trigger_failures()
            }
            Message::DismissFailuresPill => {
                self.trigger_failures.mark_read();
                Task::none()
            }
            Message::DismissWarningsPill(tab) => {
                let lines = self.session_warnings_of(tab);
                self.dismissed_warnings.insert(tab, lines);
                Task::none()
            }
            Message::DismissGraphicsPill => {
                self.render_health.dismiss_pill();
                Task::none()
            }
            Message::SessionWarnings(window, session_warnings::Message::Close) => {
                self.close_if_role(window, WindowRole::SessionWarnings)
            }
            Message::LiveForwards(window, message) => self.update_live_forwards(window, message),
            Message::LogFormatHelp(window, message) => self.route_log_format_help(window, message),
            Message::ToggleKeymaps => self.toggle_keymaps(),
            Message::Keymaps(window, keymaps::Message::Close) => {
                self.close_if_role(window, WindowRole::Keymaps)
            }
            Message::Keymaps(_, keymaps::Message::SearchChanged(text)) => {
                self.keymaps_filter.set(text);
                Task::none()
            }
            Message::Keymaps(_, keymaps::Message::SearchCleared) => {
                self.keymaps_filter.clear();
                Task::none()
            }
            Message::SendOptions(window, message) => self.route_send_options(window, message),
            Message::TriggerFailures(window, message) => {
                self.route_trigger_failures(window, message)
            }
            Message::Sftp(event) => self.route_sftp(event),
            Message::OpenSessionDetails(tab) => self.open_session_details(tab),
            Message::SessionDetails(window, message) => {
                self.update_session_details(window, message)
            }
            Message::Session(message) => self.route_session(message),
            Message::SessionSftp(message) => self.route_session_sftp(message),
            Message::CommandPanel(message) => self.route_command_panel(message),
            Message::ButtonBar(message) => self.route_button_bar(message),
            Message::RemoteDisplay(message) => {
                super::remote_display_demo::route(&mut self.panels, message);
                Task::none()
            }
            Message::Vnc(message) => self.route_vnc(message),
            Message::Files(message) => self
                .files
                .update(message, &mut self.windows)
                .map(Message::Windows),
            Message::FilesHost(window, event) => self.route_files_host(window, event),
            Message::Rdp(message) => self.route_rdp(message),
            Message::Focus(focus) => focus.task(),
            Message::Chrome(window, chord) => {
                let window = window.unwrap_or_else(|| self.windows.main_window());
                self.route_chord(window, chord)
            }
            Message::ConnectBar(message) => self.route_connect_bar(message),
            Message::NameClickDue => {
                self.name_click_timer = false;
                self.poll_name_click()
            }
            Message::AllowedScriptsRead(read) => {
                self.settings.set_allowed_scripts(read);
                Task::none()
            }
            Message::AllowedScriptRevoked(result) => {
                match result {
                    Ok(()) => self.allowed_scripts_watch.reset(),
                    Err(reason) => self.settings.set_allowed_scripts_error(reason),
                }
                Task::none()
            }
            Message::ScheduledTriggersRead(read) => {
                self.settings.set_scheduled(read);
                Task::none()
            }
            Message::ScheduledTriggerChanged(result) => {
                match result {
                    Ok(()) => self.automation.triggers_changed(),
                    Err(reason) => self.settings.set_scheduled_error(reason),
                }
                self.scheduled_stale = true;
                let refresh = Message::Automation(automation::Message::Panel(
                    automation::panel::Message::Refresh,
                ));
                Task::done(refresh)
            }
            Message::CooldownTick => {
                if self.settings_window().is_some() {
                    self.settings.sync_updates(&self.updates);
                }
                Task::none()
            }
            Message::ToolbarFocused(focused) => {
                self.toolbar_focused = focused;
                self.after_windows_changed()
            }
            Message::PasteReview(message) => self.route_paste_review(message),
            Message::CloseConfirm(answer) => self.answer_close_confirm(answer),
            Message::Automation(message) => self.route_automation(message),
            Message::Updates(message) => self.route_updates(message),
            #[cfg(feature = "screenshots")]
            Message::Screenshot(message) => self.route_screenshot(message),
        }
    }

    /// The View menu closed itself; one opened by its chord gives the keyboard back to the
    /// main window's workspace.
    fn close_view_menu(&mut self) -> Task<Message> {
        let focus = self.view_menu.close();
        if std::mem::take(&mut self.view_menu_by_chord) {
            self.focus_main_workspace()
        } else {
            focus
        }
    }

    /// Hands a message to the settings window, then gives every part that keeps a copy of a
    /// setting the values in effect now and carries out what the window asked for.
    fn route_settings(&mut self, message: settings_screen::Message) -> Task<Message> {
        let local_api = |settings: &settings_screen::SettingsModel| {
            let effective = settings.effective();
            (
                effective.local_api_enabled,
                effective.local_api_script_identities,
            )
        };
        let local_api_before = local_api(&self.settings);
        let stepped = matches!(message, settings_screen::Message::SectionStepped(_));
        let find = matches!(message, settings_screen::Message::FocusSearch);
        let was_asking = self.settings.is_asking_theme_delete();
        self.settings.update(message);
        let question = if self.settings.is_asking_theme_delete() && !was_asking {
            popup::focus(settings_screen::THEME_DELETE_POPUP)
        } else {
            Task::none()
        };
        // Up and Down in the section list select an entry; focus goes with it.
        let focus = if stepped {
            self.settings.focus_selected_section()
        } else if find {
            self.settings.focus_search()
        } else {
            Task::none()
        };
        let builtin_scripts = self.apply_builtin_scripts();
        let requests = Task::batch([
            self.apply_settings_requests(),
            question,
            focus,
            builtin_scripts,
        ]);
        if local_api(&self.settings) != local_api_before {
            self.sync_local_api();
        }
        self.sync_local_shells();
        self.automation
            .set_result_window(self.settings.effective().script_result_window);
        self.automation
            .set_builtin_runs_allowed(self.settings.effective().allow_builtin_script_runs);
        self.automation
            .set_script_secrets_forbidden(self.settings.effective().forbid_script_secrets);
        self.automation
            .set_triggers_forbidden(self.settings.effective().forbid_script_triggers);
        self.apply_pause_script_triggers();
        self.escape_policy.set(self.settings.escape_policy());
        self.session_lock.apply_settings(self.settings.effective());
        self.session_lock
            .set_source_policy(session_lock::SourcePolicy::of(self.settings.effective()));
        // New tabs and reconnects use the policy and host key choices saved now.
        self.sessions.refresh_policy(self.settings.effective());
        self.sessions.set_scrollback_cap(
            self.settings.effective().terminal_scrollback_cap,
            &mut self.windows,
        );
        self.sessions
            .set_mouse_settings(&self.settings.effective().mouse, &mut self.windows);
        let tightened = self.settings.take_tightened();
        if !tightened.is_empty() {
            // Open tabs keep what they connected with; the ones holding something the
            // policy now forbids say so.
            self.sessions
                .policy_tightened(&tightened, self.settings.effective());
            self.rdp.policy_tightened(&tightened);
        }
        self.rdp
            .set_forbid_changed_update(self.settings.effective().forbid_changed_identity_update);
        TipDelay::set_global(self.settings.effective().tooltip_delay_ms);
        MarkOfTheWeb::set_user_downloads(self.settings.effective().mark_downloads);
        self.windows
            .set_window_memory(&self.settings.effective().windows_not_remembered);
        let confirm_above = self.settings.effective().connect_confirm_above;
        let history_max = self.settings.effective().history_max;
        if let Some(tree) = self
            .panels
            .host_mut::<SessionTree>(&SessionTree::panel_id())
        {
            tree.set_confirm_connect_above(confirm_above);
            tree.set_history_max(history_max);
        }
        chrome_keys::ConnectBarChordSetting::set_global(
            self.settings.effective().connect_bar_chord,
        );
        self.refresh_system_contrast();
        self.updates
            .settings_changed(self.settings.effective(), self.settings.locked());
        // Check now: one request per press; the result reaches the Last check row
        // through the service's events (see `App::update`).
        if self.settings.take_check_request() {
            let outcome = self.updates.request_check(std::time::Instant::now());
            tracing::debug!(?outcome, "check now requested");
        }
        if let Some(mode) = self.settings.take_window_mode_request() {
            let (decision, leave_fullscreen) = self.windows.request_mode(mode, &mut self.settings);
            let leave_fullscreen = leave_fullscreen.map(Message::Windows);
            let changed = self.after_windows_changed();
            // The question that closes tabs takes keyboard focus; nothing else does. It
            // is drawn in the main window, so that window comes forward first.
            return match decision {
                ModeDecision::NeedsConfirmation { .. } => {
                    let main = self.windows.main_window();
                    let ask = self.focus(main).chain(window_modes::focus_question());
                    Task::batch([requests, changed, ask])
                }
                _ => Task::batch([requests, changed, leave_fullscreen]),
            };
        }
        // The open windows take a changed title bar setting at once.
        let title_bar = self
            .windows
            .set_title_bar(self.settings.effective().title_bar)
            .map(Message::Windows);
        Task::batch([requests, title_bar])
    }

    /// The vault's lock: Create and Manage open their windows, a source request its unlock
    /// dialog and a vault that could not be opened its notice; the rest goes to the lock
    /// itself.
    fn route_session_lock(&mut self, message: session_lock::Message) -> Task<Message> {
        match message {
            session_lock::Message::Create => {
                self.session_lock.open_setup().map(Message::VaultSetup)
            }
            session_lock::Message::Manage => self.open_vault_manager(),
            session_lock::Message::Unopened => {
                if let Some(notice) = self.session_lock.unopened_notice() {
                    self.sessions.notify(notice);
                }
                Task::none()
            }
            session_lock::Message::SourceRequested(source) => self
                .session_lock
                .source_requested(source)
                .map(Message::SourceUnlock),
            message => self.session_lock.update(message).map(Message::VaultUnlock),
        }
    }

    fn route_source_unlock(&mut self, message: source_unlock::Message) -> Task<Message> {
        let (task, resumed) = self.session_lock.source_dialog_update(message);
        // Connects that waited for the dialog go on, with the source or without it.
        let mut tasks = vec![task.map(Message::SourceUnlock)];
        for deferred in resumed {
            tasks.push(self.resume(deferred));
        }
        Task::batch(tasks)
    }

    fn route_vault_unlock(&mut self, message: vault_unlock::Message) -> Task<Message> {
        let (task, resumed) = self.session_lock.dialog_update(message);
        // Connects that waited for the dialog go on, with the vault or without it; one
        // whose credential's source is locked waits for that source's dialog next.
        let mut tasks = vec![task.map(Message::VaultUnlock)];
        for deferred in resumed {
            match self.defer_for_sources_of(deferred) {
                Some(waiting) => tasks.push(waiting),
                None => tasks.push(self.resume(deferred)),
            }
        }
        if self.session_lock.manager_after_unlock() {
            tasks.push(self.open_vault_manager());
        }
        Task::batch(tasks)
    }

    fn route_vault_setup(&mut self, message: vault_setup::Message) -> Task<Message> {
        let had_vault = self.session_lock.vault().is_some();
        let task = self.session_lock.setup_update(message);
        if !had_vault && self.session_lock.vault().is_some() {
            self.sessions.notify(strings::VAULT_CREATED.to_owned());
            self.refresh_editor_credentials();
        }
        task.map(Message::VaultSetup)
    }

    fn route_vault_manager(&mut self, message: vault_manager::Message) -> Task<Message> {
        self.session_lock
            .set_manager_window(self.credentials_window());
        let task = self.session_lock.manager_update(message);
        if let Some(notice) = self.session_lock.take_notice() {
            self.sessions.notify(notice);
        }
        if !self.session_lock.is_manager_open() {
            self.refresh_editor_credentials();
        }
        let task = task.map(Message::VaultManager);
        // The source unlock dialog is drawn in the main window.
        match self.session_lock.manager_source_unlock() {
            Some(unlock) => {
                let unlock = self.on_main_window(unlock.map(Message::SourceUnlock));
                Task::batch([task, unlock])
            }
            None => task,
        }
    }

    /// A window's close button or the OS close of `window`, routed by the window's role to what
    /// asks first or closes it; a session properties window's editor gets it otherwise.
    fn route_close_request(&mut self, window: window::Id) -> Task<Message> {
        match self.windows.role(window) {
            // Closing the main window ends the app, so it asks first while sessions are active:
            // from the OS close button and from its own title bar.
            Some(WindowRole::Main) => self.request_exit(),
            // A detached workspace window closes its tabs like Close all does, so tabs a script
            // run holds are asked about first; the window goes once its last tab is gone.
            Some(WindowRole::Workspace) => self.route(Message::Windows(
                window_modes::Message::Workspace(window, workspace::Message::CloseAll),
            )),
            // The import and export window's close buttons ask while an export runs.
            Some(WindowRole::ImportExport) => {
                self.route_import_export(import_export::Message::CloseRequested)
            }
            // The credential manager's close button asks the manager first, like the editor's.
            Some(WindowRole::Credentials) => {
                self.route_vault_manager(vault_manager::Message::Close)
            }
            // So does the profile editors': it asks when the open profile has unsaved changes.
            Some(WindowRole::Profiles) => {
                self.route_profile_editors(profile_editors::Message::Close)
            }
            // And the bulk properties window's: it asks when a field was changed.
            Some(WindowRole::BulkProperties) => {
                self.route_bulk_properties(window, session_editor::Message::CloseRequested)
            }
            // The theme editor's asks when it has unsaved edits.
            Some(WindowRole::ThemeEditor) => {
                self.route_theme_editor(theme_editor::Message::CloseRequested)
            }
            // A script's properties and the settings of several scripts ask like their own
            // Close buttons.
            Some(WindowRole::ScriptProperties) => {
                let close = script_windows::properties::Message::Close;
                self.route_script_window(window, script_windows::Message::Properties(close))
            }
            Some(WindowRole::ScriptBulk) => {
                let close = script_windows::bulk::Message::Close;
                self.route_script_window(window, script_windows::Message::Bulk(close))
            }
            _ => self.update_session_editor(window, session_editor::Message::CloseRequested),
        }
    }

    fn route_session_properties(
        &mut self,
        window: window::Id,
        message: session_editor::Message,
    ) -> Task<Message> {
        match message {
            // The credential manager has a window of its own; the editor stays open and gets the
            // changed credentials when it closes (`refresh_editor_credentials`).
            session_editor::Message::ManageCredentials => self.open_vault_manager(),
            session_editor::Message::CloseRequested => self.route_close_request(window),
            message => self.update_session_editor(window, message),
        }
    }

    /// Hands a message to the session editor of a session properties window; the window closes
    /// with its editor.
    fn update_session_editor(
        &mut self,
        window: window::Id,
        message: session_editor::Message,
    ) -> Task<Message> {
        let updated = self.session_editors.update(window, message);
        if let Some(saved) = &updated.saved
            && let Some(tab) = saved.origin
        {
            self.bind_tab_to_saved(tab, saved.session, &saved.name);
        }
        let task = updated
            .task
            .map(move |message| Message::SessionProperties(window, message));
        if updated.closed && self.windows.role(window) == Some(WindowRole::SessionProperties) {
            let close = self.close(window);
            return Task::batch([task, close]);
        }
        task
    }

    fn route_bulk_properties(
        &mut self,
        window: window::Id,
        message: session_editor::Message,
    ) -> Task<Message> {
        if matches!(message, session_editor::Message::ManageCredentials) {
            return self.open_vault_manager();
        }
        let updated = self.bulk_editors.update(window, message);
        let task = updated
            .task
            .map(move |message| Message::BulkProperties(window, message));
        if updated.vanished > 0 {
            self.sessions
                .notify(strings::bulk_sessions_gone(updated.vanished));
        }
        if updated.closed && self.windows.role(window) == Some(WindowRole::BulkProperties) {
            let close = self.close(window);
            return Task::batch([task, close]);
        }
        task
    }

    fn route_panels(&mut self, message: panels::Message) -> Task<Message> {
        // With keyboard focus in the connect bar, the divider chord sizes the bar.
        if let panels::Message::ResizeDivider(heading) = message
            && self.connect_bar.is_focused()
            && matches!(heading, panels::Heading::Left | panels::Heading::Right)
        {
            let step = if heading == panels::Heading::Right {
                panels::RESIZE_STEP
            } else {
                -panels::RESIZE_STEP
            };
            return self.route_connect_bar(connect_bar::Message::ResizeBy(step));
        }
        let task = self.panels.update(message);
        let history = self.sync_tree_history_shown();
        let sessions = self.after_windows_changed();
        Task::batch([task, history, sessions])
    }

    fn route_blur(&mut self, cause: panels::BlurCause) -> Task<Message> {
        // Focus that moved to one of the app's own windows, or came back, is no blur.
        if cause == panels::BlurCause::WindowUnfocus && self.windows.registry().focused().is_some()
        {
            return Task::none();
        }
        let task = self.panels.blur(cause, None);
        let sessions = self.after_windows_changed();
        Task::batch([task, sessions])
    }

    /// The OS light/dark mode changed or was read; the reduced-motion setting is read with it.
    fn system_theme_mode_read(&mut self, mode: Mode) -> Task<Message> {
        self.system_mode = mode;
        self.refresh_system_contrast();
        Self::read_system_motion()
    }

    fn contrast_tick(&self) -> Task<Message> {
        if ContrastWatch::active(self.settings.effective().theme) {
            Task::perform(ContrastWatch::read(), Message::SystemContrastRead)
        } else {
            Task::none()
        }
    }

    fn system_contrast_read(&mut self, read: SystemContrast) {
        // A reading that finished after the choice changed is stale.
        if ContrastWatch::active(self.settings.effective().theme) {
            // The views resolve the theme on every draw, so the new value is all it takes.
            self.system_contrast.adopt(read);
        }
    }

    /// Requests the update check a click on the title bar's app name asks for once no double
    /// click can follow; while one still can, a timer polls again.
    fn poll_name_click(&mut self) -> Task<Message> {
        let now = std::time::Instant::now();
        match self.windows.take_name_click(now) {
            crate::title_bar::NameClick::None => {}
            crate::title_bar::NameClick::Pending(wait) => {
                // The timer already out polls again; every windows message passes here meanwhile.
                if self.name_click_timer {
                    return Task::none();
                }
                self.name_click_timer = true;
                return Task::perform(tokio::time::sleep(wait), |()| Message::NameClickDue);
            }
            crate::title_bar::NameClick::Ready => {
                if self.updates.is_up_to_date() {
                    let outcome = self.updates.request_check(now);
                    tracing::debug!(?outcome, "title bar check requested");
                }
            }
        }
        Task::none()
    }

    fn route_windows(&mut self, message: window_modes::Message) -> Task<Message> {
        // A properties, credentials, profiles or script settings window's own close button asks
        // about unsaved changes first, as the OS close button does; the main, a workspace and the
        // import and export window's ask too.
        if let window_modes::Message::TitleBar(window, title_bar::Message::Close) = message
            && matches!(
                self.windows.role(window),
                Some(
                    WindowRole::Main
                        | WindowRole::Workspace
                        | WindowRole::ImportExport
                        | WindowRole::SessionProperties
                        | WindowRole::Credentials
                        | WindowRole::Profiles
                        | WindowRole::BulkProperties
                        | WindowRole::ThemeEditor
                        | WindowRole::ScriptProperties
                        | WindowRole::ScriptBulk
                )
            )
        {
            return self.route_close_request(window);
        }
        // A click into the main window's workspace takes the keyboard from its panels.
        let claimed = if message.claims_keyboard_of(self.windows.main_window()) {
            Task::batch([self.panels.focus_workspace(), self.release_toolbar_focus()])
        } else {
            Task::none()
        };
        // The pointer moving onto a tab strip leaves a hover-opened panel overlay.
        let left = if message.enters_tab_strip_of(self.windows.main_window()) {
            self.panels.update(panels::Message::OverlayLeft)
        } else {
            Task::none()
        };
        let blur = self.blur_after(&message);
        let task = self.windows.update(message, &mut self.settings);
        let name_click = self.poll_name_click();
        if self.windows.is_shutting_down() {
            self.automation.stop_local_api();
        }
        let sessions = self.after_windows_changed();
        Task::batch([
            claimed,
            left,
            blur,
            task.map(Message::Windows),
            name_click,
            sessions,
        ])
    }

    /// Takes the keyboard from the toolbar, as a click into the workspace does for a panel: a
    /// display is not a focusable widget, so the toolbar control that had focus would otherwise
    /// keep it and `after_windows_changed` would take the keyboard back from the display.
    fn release_toolbar_focus(&mut self) -> Task<Message> {
        if !self.toolbar_has_focus() {
            return Task::none();
        }
        self.toolbar_focused = false;
        self.connect_bar.blur();
        unfocus_all()
    }

    /// The capture pill of `tab`'s status bar: its display takes the keyboard or gives it back,
    /// through the workspace message the chord and a click use, so the panels let go of it.
    fn set_display_keyboard(&mut self, tab: TabId, claim: bool) -> Task<Message> {
        let Some(window) = self.windows.find_tab(tab) else {
            return Task::none();
        };
        self.route_windows(window_modes::Message::Workspace(
            window,
            workspace::Message::SetKeyboard(tab, claim),
        ))
    }

    fn route_viewer(&mut self, window: window::Id, message: viewer::Message) -> Task<Message> {
        let updated = self.viewers.update(window, message);
        let task = updated
            .task
            .map(move |message| Message::Viewer(window, message));
        if updated.closed && self.windows.role(window) == Some(WindowRole::FileViewer) {
            let close = self.close(window);
            return Task::batch([task, close]);
        }
        task
    }

    fn route_failure_detail(
        &mut self,
        window: window::Id,
        message: failure_detail::Message,
    ) -> Task<Message> {
        let updated = self.failure_details.update(window, message);
        let task = updated
            .task
            .map(move |message| Message::FailureDetail(window, message));
        if updated.closed && self.windows.role(window) == Some(WindowRole::FailureDetail) {
            let close = self.close(window);
            return Task::batch([task, close]);
        }
        task
    }

    fn route_script_window(
        &mut self,
        window: window::Id,
        message: script_windows::Message,
    ) -> Task<Message> {
        let updated = self.script_windows.update(window, message);
        let mut task = updated
            .task
            .map(move |message| Message::ScriptWindow(window, message));
        if updated.settings_saved {
            self.automation.triggers_changed();
            self.scheduled_stale = true;
            // The Scripts panel reads the saved choices again for its rows and details.
            let refresh = Message::Automation(automation::Message::Panel(
                automation::panel::Message::Refresh,
            ));
            task = Task::batch([task, Task::done(refresh)]);
        }
        if updated.closed
            && matches!(
                self.windows.role(window),
                Some(WindowRole::ScriptProperties | WindowRole::ScriptRun | WindowRole::ScriptBulk)
            )
        {
            let close = self.close(window);
            return Task::batch([task, close]);
        }
        task
    }

    /// Closes `window` when it still has `role`.
    fn close_if_role(&mut self, window: window::Id, role: WindowRole) -> Task<Message> {
        if self.windows.role(window) == Some(role) {
            self.close(window)
        } else {
            Task::none()
        }
    }

    fn route_log_format_help(
        &mut self,
        window: window::Id,
        message: log_format_help::Message,
    ) -> Task<Message> {
        match message {
            log_format_help::Message::Copy(format) => iced::clipboard::write(format),
            log_format_help::Message::Close => {
                self.close_if_role(window, WindowRole::LogFormatHelp)
            }
        }
    }

    fn route_send_options(
        &mut self,
        window: window::Id,
        message: send_options::Message,
    ) -> Task<Message> {
        match message {
            send_options::Message::Insert(text) => {
                self.profile_editors.insert_into_button_text(&text);
                Task::none()
            }
            send_options::Message::Close => self.close_if_role(window, WindowRole::SendOptions),
        }
    }

    fn route_trigger_failures(
        &mut self,
        window: window::Id,
        message: script_windows::failures::Message,
    ) -> Task<Message> {
        match message {
            script_windows::failures::Message::OpenRun(run) => self.open_script_run(run),
            script_windows::failures::Message::OpenProperties(script) => {
                self.open_script_properties(script)
            }
            script_windows::failures::Message::Close => {
                self.close_if_role(window, WindowRole::TriggerFailures)
            }
        }
    }

    fn route_sftp(&mut self, event: sftp_panel::Event) -> Task<Message> {
        if let sftp_panel::Event::FileDropped(_) = &event {
            // The OS drop is lost: files dropped on the window never reach what a dialog covers.
            // The Scripts panel takes the drop when it is the target (`scripts_take_drop`).
            if self.modal_open() || self.scripts_take_drop() {
                return Task::none();
            }
        }
        let progress = event.is_progress();
        let task = self.sftp.update(&mut self.panels, event);
        if progress {
            return task;
        }
        Task::batch([task, self.after_windows_changed()])
    }

    fn route_session(&mut self, message: session::Message) -> Task<Message> {
        match message {
            session::Message::Prompt(session::prompt::Message::BrowseKey(id)) => {
                self.browse_key_file(id)
            }
            session::Message::Prompt(session::prompt::Message::Unlock) => {
                self.route_session_lock(session_lock::Message::OpenUnlock)
            }
            session::Message::Bar(tab, BarAction::Sftp) => {
                let task = self.session_sftp.toggle(
                    tab,
                    &mut self.sessions,
                    &mut self.sftp,
                    &mut self.panels,
                );
                self.sync_sftp_launcher();
                task
            }
            message => {
                // A connect that waited for an answer (a username, a vault unlock) opens its
                // tab only now, so the session list is left here rather than at the click.
                let may_open = matches!(
                    message,
                    session::Message::Prompt(_) | session::Message::CredentialUnlocked { .. }
                );
                let before = self.sessions.tabs().count();
                let effects = self.sessions.update(
                    message,
                    self.settings.effective(),
                    self.settings.locked(),
                    &mut self.windows,
                );
                let focus = if may_open {
                    self.focus_new_session(before)
                } else {
                    Task::none()
                };
                Task::batch([focus, self.session_effects(effects)])
            }
        }
    }

    /// Shows the key file dialog of sign-in prompt `id` in front of the window its dialog is
    /// drawn in; the chosen file goes back to that prompt.
    fn browse_key_file(&self, id: session::prompt::PromptId) -> Task<Message> {
        let Some(request) = self.sessions.key_file_request(id) else {
            return Task::none();
        };
        let window = self
            .sessions
            .dialog_owner()
            .map(|owner| self.windows.window_for(owner));
        self.file_picker.pick(window, request).map(move |path| {
            Message::Session(session::Message::Prompt(
                session::prompt::Message::KeyPicked(id, path),
            ))
        })
    }

    fn route_session_sftp(&mut self, message: session::sftp::Message) -> Task<Message> {
        let task = self.session_sftp.on_message(
            message,
            &mut self.sessions,
            &mut self.sftp,
            &mut self.panels,
        );
        self.sync_sftp_launcher();
        task
    }

    fn route_button_bar(&mut self, message: button_bar_panel::Message) -> Task<Message> {
        match message {
            button_bar_panel::Message::EditBars => self.route_profile_editors(
                profile_editors::Message::Open(profile_editors::ProfileType::ButtonBar),
            ),
            button_bar_panel::Message::EditBar(bar) => self.edit_button_bar(bar),
            message => {
                let Some(bars) = self
                    .panels
                    .host_mut::<ButtonBarPanel>(&ButtonBarPanel::panel_id())
                else {
                    return Task::none();
                };
                let tabs =
                    UserSendTabs::new(&self.windows, &self.sessions, self.automation.holds());
                let task = bars.update(message, &tabs).map(Message::ButtonBar);
                if bars.take_acted() {
                    return Task::batch([
                        task,
                        self.panels.action_done(&ButtonBarPanel::panel_id()),
                    ]);
                }
                task
            }
        }
    }

    fn route_vnc(&mut self, message: crate::vnc::Message) -> Task<Message> {
        if let crate::vnc::Message::Prompt(crate::vnc::prompt::Message::Unlock) = message {
            return self.route_session_lock(session_lock::Message::OpenUnlock);
        }
        if let crate::vnc::Message::Reconnect { tab } = message {
            return self.vnc_connection_action(tab, TabAction::Reconnect);
        }
        if let crate::vnc::Message::SetKeyboard { tab, claim } = message {
            return self.set_display_keyboard(tab, claim);
        }
        self.vnc
            .update(message, &mut self.windows)
            .map(Message::Vnc)
    }

    fn route_files_host(&mut self, window: Option<window::Id>, event: HostEvent) -> Task<Message> {
        if let HostEvent::FileDropped(_) = &event {
            // The OS drop is lost: files dropped on the window never reach what a dialog covers.
            if self.modal_open() {
                return Task::none();
            }
            // An SFTP drawer open over the main window takes the drop (`SftpHost`), and so does
            // a visible Scripts panel.
            if window == Some(self.windows.main_window())
                && (self.sftp.takes_drop(&self.panels) || ScriptDrops::takes_drop(&self.panels))
            {
                return Task::none();
            }
        }
        self.files
            .host_event(window, event, &mut self.windows)
            .map(Message::Windows)
    }

    fn route_rdp(&mut self, message: rdp_session::Message) -> Task<Message> {
        let waiting = match &message {
            rdp_session::Message::Prompt(rdp_session::prompt::Message::Unlock) => {
                return self.route_session_lock(session_lock::Message::OpenUnlock);
            }
            rdp_session::Message::Bar(tab, BarAction::SetKeyboard(claim)) => {
                return self.set_display_keyboard(*tab, *claim);
            }
            rdp_session::Message::Bar(tab, BarAction::Reconnect) => {
                self.defer_tab(*tab, Deferred::RdpReconnect(*tab))
            }
            rdp_session::Message::Tab(tab, RdpTabAction::Retry) => {
                self.defer_tab(*tab, Deferred::RdpRetry(*tab))
            }
            _ => None,
        };
        waiting.unwrap_or_else(|| self.rdp_update(message))
    }

    fn route_automation(&mut self, message: automation::Message) -> Task<Message> {
        match message {
            automation::Message::ProfilesChanged => {
                self.reapply_profiles();
                Task::none()
            }
            // A script's import changed the settings file (the settings path reads it and
            // applies it) or wrote profiles (open tabs resolve them again).
            automation::Message::Event(automation::Event::ImportApplied { settings, profiles }) => {
                if profiles {
                    self.reapply_profiles();
                }
                if settings {
                    return self.route_settings(settings_screen::Message::Reload);
                }
                Task::none()
            }
            automation::Message::Panel(automation::panel::Message::Properties(name)) => {
                self.open_script_properties(name)
            }
            automation::Message::Panel(automation::panel::Message::EditSeveral) => {
                self.open_script_bulk()
            }
            automation::Message::Panel(automation::panel::Message::OpenRun(run)) => {
                self.open_script_run(run)
            }
            automation::Message::Panel(automation::panel::Message::BuiltinScriptsToggled(
                enabled,
            )) => {
                // The setting is the one the Settings row edits; the panel follows it.
                self.settings.save_builtin_scripts(enabled);
                self.apply_builtin_scripts()
            }
            automation::Message::Panel(automation::panel::Message::TriggersPausedToggled(
                paused,
            )) => {
                // The setting is the one the Settings row edits; the panel follows it.
                self.settings.save_pause_script_triggers(paused);
                self.apply_pause_script_triggers();
                Task::none()
            }
            message => self.update_automation(message),
        }
    }

    /// Hands a message to the scripting host and carries out what it asks for: the run window
    /// to show and the connect a script asked for.
    fn update_automation(&mut self, message: automation::Message) -> Task<Message> {
        let outcome = self.automation.update(
            message,
            &mut self.sessions,
            &mut self.rdp,
            &mut self.windows,
            &mut self.panels,
        );
        let task = outcome.task.map(Message::Automation);
        if self.automation.take_library_changed() {
            self.session_lock.set_script_offers(
                self.automation.script_names(),
                self.automation.script_identities(),
            );
        }
        // A run pressed in the Scripts drawer was attempted: Close on action applies.
        let task = if outcome.attempted_from_panel {
            Task::batch([task, self.panels.action_done(&ScriptsPanel::panel_id())])
        } else {
            task
        };
        let task = match outcome.open_run {
            Some(run) => Task::batch([task, self.open_script_run_keeping_focus(run)]),
            None => task,
        };
        self.report_trigger_failures(outcome.triggered_failure);
        let Some(connect) = outcome.connect else {
            return task;
        };
        // A script's `sessions.connect` opens the tab the way the session tree does.
        let opened = self.session_tree_action_from(
            session_tree::Action::Connect(connect.session()),
            Initiator::Automation,
        );
        self.automation.connected(
            connect,
            &mut self.sessions,
            &mut self.rdp,
            &mut self.windows,
        );
        Task::batch([task, opened])
    }

    fn route_updates(&mut self, message: updates::Message) -> Task<Message> {
        if matches!(message, updates::Message::Open) {
            return self.open_update_window();
        }
        self.updates
            .update(message, &self.windows)
            .map(Message::Updates)
    }

    /// Runs a chrome shortcut the way the matching toolbar or status bar button would.
    /// Dropped while a dialog covers `window` or the main window: a chord already in
    /// flight when the dialog opened must not act on what is behind it.
    pub(super) fn route_chord(&mut self, window: window::Id, chord: Chord) -> Task<Message> {
        if self.modal_in(window)
            || self.modal_in(self.windows.main_window())
            || (chord.is_main_window_only() && window != self.windows.main_window())
        {
            return Task::none();
        }
        match chord {
            Chord::Settings => self.open_settings(),
            Chord::Workspace => self.focus_main_workspace(),
            Chord::ProfileEditors => {
                self.route(Message::ProfileEditors(profile_editors::Message::Show))
            }
            Chord::View => {
                let main = self.windows.main_window();
                self.view_menu_by_chord = true;
                self.view_menu.open_on_content();
                self.focus(main)
            }
            Chord::Reconnect => self.active_tab_action(window, TabAction::Reconnect),
            Chord::Disconnect => self.active_tab_action(window, TabAction::Disconnect),
            Chord::Sftp => BarAction::for_chord(chord)
                .and_then(|action| self.bar_message(window, action))
                .map_or_else(Task::none, |message| self.route(message)),
            // The main window has the toolbar's bar; a workspace window opens its prompt.
            Chord::ConnectBar if window == self.windows.main_window() => {
                let focus = self.connect_bar.focus();
                Task::batch([focus, self.after_windows_changed()])
            }
            Chord::ConnectBar => {
                let focus = self
                    .windows
                    .workspace_mut(window)
                    .map_or_else(Task::none, workspace::Workspace::open_connect_prompt);
                Task::batch([focus, self.after_windows_changed()])
            }
        }
    }

    /// Hands a message to the toolbar's connect bar and carries out what it asks: the saved
    /// session or the ad hoc host connects the way the session tree's requests do.
    fn route_connect_bar(&mut self, message: connect_bar::Message) -> Task<Message> {
        self.sync_local_shells();
        let outcome = self.connect_bar.update(message);
        self.refresh_connect_matches();
        let task = match outcome {
            connect_bar::Outcome::None => Task::none(),
            connect_bar::Outcome::Resized => {
                self.panels.set_connect_width(self.connect_bar.width());
                Task::none()
            }
            // Escape gives the keyboard back to the workspace.
            connect_bar::Outcome::Closed => unfocus_all(),
            connect_bar::Outcome::OpenSession(id) => Task::batch([
                unfocus_all(),
                self.unlock_or_session_tree_action(session_tree::Action::Connect(id)),
            ]),
            connect_bar::Outcome::Connect(request) => Task::batch([
                unfocus_all(),
                self.session_tree_action(session_tree::Action::QuickConnect(request)),
            ]),
        };
        Task::batch([task, self.after_windows_changed()])
    }

    /// Hands a message to the send panel, then delivers the send it asks for (if any) to its
    /// target sessions. The snapshot of open tabs is refreshed first so the send resolves
    /// against what is open now. The task focuses the confirmation popup when the message
    /// opened it, and the text box after a key chip.
    fn route_command_panel(&mut self, message: command_panel::Message) -> Task<Message> {
        self.refresh_command_panel();
        let groups_change = matches!(
            message,
            command_panel::Message::SaveGroup | command_panel::Message::DeleteGroup
        );
        // A key chip takes focus when pressed; typing carries on in the text box.
        let refocus = matches!(message, command_panel::Message::InsertKey(_));
        let Some(panel) = self
            .panels
            .host_mut::<CommandPanel>(&CommandPanel::panel_id())
        else {
            return Task::none();
        };
        let was_asking = panel.is_asking();
        let mut attempted = false;
        if let Some(dispatch) = panel.update(message) {
            panel.delivered(dispatch.deliver(&UserSendTabs::new(
                &self.windows,
                &self.sessions,
                self.automation.holds(),
            )));
            attempted = true;
        }
        let focus = if panel.is_asking() && !was_asking {
            CommandPanel::question_focus().map(Message::CommandPanel)
        } else if refocus {
            CommandPanel::input_focus().map(Message::CommandPanel)
        } else {
            Task::none()
        };
        self.mark_broadcast_members();
        if groups_change
            && let Some(bars) = self
                .panels
                .host_mut::<ButtonBarPanel>(&ButtonBarPanel::panel_id())
        {
            bars.refresh_groups();
        }
        // Every delivery counts as an attempt, whether or not a session was reached.
        if attempted {
            return Task::batch([focus, self.panels.action_done(&CommandPanel::panel_id())]);
        }
        focus
    }

    /// Hands a message to the session tree and routes what the panel asks the app to do.
    fn route_session_tree(&mut self, message: session_tree::Message) -> Task<Message> {
        let Some(tree) = self
            .panels
            .host_mut::<SessionTree>(&SessionTree::panel_id())
        else {
            return Task::none();
        };
        let resized =
            matches!(&message, session_tree::Message::HistoryResized(change) if change.finished);
        let outcome = tree.update(message);
        // A finished drag or key move of the history's divider: the saved layout keeps it.
        if resized {
            let split = tree.history_split();
            self.panels.set_history_split(split);
        }
        let mut tasks = vec![outcome.task.map(Message::SessionTree)];
        tasks.extend(
            outcome
                .actions
                .into_iter()
                .map(|action| self.unlock_or_session_tree_action(action)),
        );
        Task::batch(tasks)
    }

    /// Hands a message to the one-time connect dialog. Browse and Unlock open the dialogs they
    /// stand for; Connect closes it and connects the session once with the answer.
    fn route_one_time_dialog(&mut self, message: one_time_connect::Message) -> Task<Message> {
        let Some(open) = self.one_time_dialog.as_mut() else {
            return Task::none();
        };
        let (outcome, task) = open.dialog.update(message);
        let task = task.map(Message::OneTimeDialog);
        match outcome {
            one_time_connect::Outcome::Open => task,
            one_time_connect::Outcome::Browse(request) => {
                let window = Some(self.windows.window_for(open.owner));
                let picked = self
                    .file_picker
                    .pick(window, request)
                    .map(|path| Message::OneTimeDialog(one_time_connect::Message::Picked(path)));
                Task::batch([task, picked])
            }
            one_time_connect::Outcome::Unlock => Task::batch([
                task,
                self.route_session_lock(session_lock::Message::OpenUnlock),
            ]),
            one_time_connect::Outcome::Cancelled => {
                self.one_time_dialog = None;
                task
            }
            one_time_connect::Outcome::Connect {
                protocol,
                credential,
            } => {
                let session = open.session;
                self.one_time_dialog = None;
                Task::batch([
                    task,
                    self.unlock_or_session_tree_action(session_tree::Action::OneTimeConnect {
                        session,
                        protocol,
                        credential,
                    }),
                ])
            }
        }
    }

    /// Gives the one-time connect dialog and every sign-in prompt the vault credentials as the
    /// vault stands now, after it was unlocked or locked.
    pub(super) fn refresh_saved_credentials(&mut self) {
        let shown = self.one_time_dialog.is_some()
            || self.sessions.has_prompt()
            || self.rdp.has_prompt()
            || self.vnc.has_prompt();
        if !shown {
            return;
        }
        let saved = self.saved_credentials();
        self.sessions.refresh_saved(&saved);
        self.rdp.refresh_saved(&saved);
        self.vnc.refresh_saved(&saved);
        if let Some(open) = self.one_time_dialog.as_mut() {
            open.dialog.set_saved(saved);
        }
    }

    /// Hands a message to the folder picker; its answer goes back to the session tree as the move.
    fn route_folder_picker(&mut self, message: folder_picker::Message) -> Task<Message> {
        let Some(open) = self.folder_picker.as_mut() else {
            return Task::none();
        };
        let (outcome, task) = open.picker.update(message);
        let task = task.map(Message::FolderPicker);
        let answered = match outcome {
            folder_picker::Outcome::Open => return task,
            folder_picker::Outcome::Cancelled => None,
            folder_picker::Outcome::Chosen(folder) => Some(folder),
        };
        let Some(MovePicker { request, .. }) = self.folder_picker.take() else {
            return task;
        };
        match answered {
            Some(folder) => Task::batch([
                task,
                self.route_session_tree(session_tree::Message::MoveTo(
                    request.into_nodes(),
                    folder,
                )),
            ]),
            None => task,
        }
    }

    /// Hands a message to the profile editors. Opening them opens their window, or focuses it
    /// when it is already open; a type asked for then is a tab switch, which asks first when
    /// the open profile has unsaved changes.
    fn route_profile_editors(&mut self, message: profile_editors::Message) -> Task<Message> {
        let opening = matches!(
            message,
            profile_editors::Message::Open(_)
                | profile_editors::Message::Show
                | profile_editors::Message::EditBar(_)
        );
        if opening || matches!(message, profile_editors::Message::Switch(_)) {
            self.refresh_profile_editor_offers();
        }
        let window = self.profiles_window();
        self.profile_editors.set_window(window);
        let message = match message {
            profile_editors::Message::Open(ty) if window.is_some() => {
                profile_editors::Message::Switch(ty)
            }
            message => message,
        };
        let mut task = self
            .profile_editors
            .update(message)
            .map(Message::ProfileEditors);
        if let Some(share) = self.profile_editors.take_list_split() {
            self.panels.set_profile_list_split(share);
        }
        if self.profile_editors.take_credential_request() {
            task = Task::batch([task, self.open_vault_manager()]);
        }
        if self.profile_editors.take_options_request() {
            task = Task::batch([task, self.open_send_options()]);
        }
        if !self.profile_editors.take_changes().is_empty() {
            self.reapply_profiles();
        }
        match (opening, window) {
            (false, _) => task,
            (true, Some(window)) => Task::batch([self.focus(window), task]),
            // The first focus request has to find the window's widgets.
            (true, None) => self.open_child(ChildKind::Profiles).1.chain(task),
        }
    }

    /// Hands a message to the theme editor. A theme it saved is loaded at once (the whole app
    /// takes it if it is the one in use) and, when the user asked, selected.
    fn route_theme_editor(&mut self, message: theme_editor::Message) -> Task<Message> {
        let env = theme_editor::Env {
            store: &self.theme_store,
            catalog: &self.themes,
        };
        let update = self.theme_editors.update(message, &env);
        let task = update.task.map(Message::ThemeEditor);
        if let Some(saved) = update.saved {
            self.reload_themes();
            if saved.select {
                self.settings
                    .update(settings_screen::Message::CustomThemeSelected(saved.id));
            }
        }
        task
    }

    /// Hands a message to the import and export window and carries out what it asks for.
    fn route_import_export(&mut self, message: import_export::Message) -> Task<Message> {
        let window = self.import_export_window();
        let update = self.import_export.update(message, window);
        let task = update.task.map(Message::ImportExport);
        match update.request {
            Some(import_export::Request::UnlockVault) => {
                let unlock = self
                    .session_lock
                    .update(session_lock::Message::OpenUnlock)
                    .map(Message::VaultUnlock);
                Task::batch([task, self.on_main_window(unlock)])
            }
            // An import changed the settings file (the settings path reads it and applies it)
            // and wrote profiles (open tabs resolve them again).
            Some(import_export::Request::ImportApplied { settings, profiles }) => {
                let reload = if settings {
                    self.route(Message::Settings(settings_screen::Message::Reload))
                } else {
                    Task::none()
                };
                if profiles {
                    self.reapply_profiles();
                }
                Task::batch([task, reload])
            }
            None => task,
        }
    }

    /// Carries out a review popup's message: the checkbox is the pasting tab's multi-line paste
    /// unit, the answer goes to the terminal that holds the paste.
    fn route_paste_review(&mut self, message: paste_review::Message) -> Task<Message> {
        if let paste_review::Message::AskToggled(tab, ask) = message {
            // Saved where the pasting tab reads it: its session or the profile it inherits from.
            self.sessions.set_paste_question(
                tab,
                ask,
                self.settings.effective(),
                self.settings.locked(),
                &mut self.windows,
            );
            return Task::none();
        }
        match self.paste_reviews.update(message) {
            Some(Answer::Paste(tab, text)) => self.resolve_paste(tab, Some(text)),
            Some(Answer::Cancel(tab)) => self.resolve_paste(tab, None),
            None => {}
        }
        Task::none()
    }
}
