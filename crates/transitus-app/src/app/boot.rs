//! Start-up and the pass after every window change: [`run`] starts the GUI, [`App::boot`]
//! builds the app and opens the main window, and [`App::after_windows_changed`] carries out what
//! the windows report.

use transitus_core::profiles::protocol::MigrationOutcome;
use transitus_term::session_log::SessionLogger;

use super::*;

/// Starts the GUI and blocks until it exits.
pub fn run(
    paths: AppPaths,
    vault: VaultAtStart,
    graphics: GraphicsSignals,
    log: Option<LogHandle>,
    typography: &TypographySettings,
) -> iced::Result {
    // The system font scan takes about a second; overlap it with window and GPU start-up.
    Fonts::prewarm();
    let ui = theme::UiTypography::resolve(
        &typography.ui_font_family,
        typography.ui_font_size,
        |family| Fonts::shared().with(|fonts| fonts.has_family(family)),
    );
    // iced may call the boot function more than once in principle, but `Vault` cannot be
    // cloned, so the first call takes it.
    let vault = Mutex::new(Some(vault));
    let daemon = iced::daemon(
        move || {
            let vault = vault.lock_recover().take().unwrap_or_default();
            App::boot(&paths, vault, graphics.clone(), log.clone())
        },
        App::update,
        App::view,
    );
    let daemon = theme::FONT_FILES
        .into_iter()
        .fold(daemon, |daemon, font| daemon.font(font))
        .font(crate::widgets::icon::ICON_FONT_FILE)
        .default_font(ui.font)
        .title(App::title)
        .theme(App::theme)
        .subscription(App::subscription);
    #[cfg(not(feature = "screenshots"))]
    let daemon = daemon.scale_factor(move |_: &App, _| ui.scale);
    // Screenshot runs scale the layout so the PNGs come out at the asked scale (dev_screenshots).
    #[cfg(feature = "screenshots")]
    let daemon = daemon.scale_factor(App::screenshot_scale);
    let result = {
        let _logs = SessionLogsAtExit;
        daemon.run()
    };
    // The loop is over; stop the update service and start the new version when asked.
    updates::finish_exit();
    result
}

/// Lets the session logs finish when the loop is over, however it ended: the windows are gone by
/// then, and the loop may end without closing its tabs.
struct SessionLogsAtExit;

impl Drop for SessionLogsAtExit {
    fn drop(&mut self) {
        SessionLogger::finish_all();
    }
}

impl App {
    /// Loads the settings and themes, and opens the main window (with the vault unlock dialog
    /// over it when the vault waits for its master password).
    pub fn boot(
        paths: &AppPaths,
        vault: VaultAtStart,
        graphics: GraphicsSignals,
        log: Option<LogHandle>,
    ) -> (Self, Task<Message>) {
        #[cfg(feature = "screenshots")]
        let (screenshots, vault) = dev_screenshots::begin(paths, vault);
        let settings = SettingsModel::load(paths.config_dir());
        // Every profile store and resolver opened from now on lists the policy's profiles.
        settings
            .effective()
            .provided_protocol_profiles
            .clone()
            .install();
        // Before any other store opens: moves an older install to protocol profiles, once. A
        // logging default the admin policy manages stays the policy's and is not moved.
        let migration = transitus_core::profiles::protocol::MigrationRunner::for_paths(paths)
            .with_managed_logging(settings.locked().session_logging_default)
            .run();
        let themes = ThemeCatalog::load(paths.config_dir());
        // Read before the main window opens, which reopens where it was.
        let mut window_states = ChildWindows::default();
        let window_notice = window_states.load(paths.config_dir());
        let vault_problem = vault.problem.clone();
        let (mut app, open) = Self::with_parts(settings, themes, vault, window_states);
        app.settings.set_paths(paths.clone());
        app.graphics = graphics;
        app.log = log;
        #[cfg(feature = "screenshots")]
        {
            app.screenshots = screenshots;
            if app.screenshots.is_some() {
                app.graphics = dev_screenshots::graphics_signals();
            }
        }
        app.notify_start_problems(vault_problem, &migration);
        // Before the session tree reads the store: an empty store starts with an example.
        ExampleSeed::run_at(
            paths.data_dir(),
            SESSION_BACKUPS,
            app.settings.effective().local_shells_allowed,
            &strings::EXAMPLE_SESSION,
        );
        // Read once: a change of the folder applies on the next start.
        let library_root = app.settings.effective().script_library_root(paths);
        app.session_lock.set_dirs(
            paths.config_dir(),
            paths.data_dir(),
            library_root.clone(),
            paths.vault_dir(),
        );
        app.session_lock.configure_sources(
            paths.config_dir(),
            paths.data_dir(),
            session_lock::SourcePolicy::of(app.settings.effective()),
        );
        let open = open.chain(app.session_lock.open_at_start().map(Message::VaultUnlock));
        let vault_requests = app.session_lock.request_task().map(Message::SessionLock);
        // Panels are registered by now, so the saved layout applies to all of them.
        app.panels.load_persisted(paths.config_dir());
        app.connect_bar.set_width(app.panels.connect_width());
        // One set of file browser sizes for every drawer and tab, so a resize shows in all.
        let file_splits = FileSplits::new(app.panels.files_split());
        app.files.use_splits(file_splits.clone());
        app.sftp.use_splits(file_splits);
        app.windows.load_persisted(paths.config_dir());
        let open = open.chain(app.windows.reopen_saved_windows().map(Message::Windows));
        if let Some(notice) = window_notice {
            app.sessions.notify(notice);
        }
        let panels_ready = app.panels.sync();
        app.restore_tree_folders(paths.config_dir());
        app.restore_tree_history(paths.config_dir());
        let session_tree_ready = app.open_session_tree(paths.data_dir());
        if let Some(bars) = app
            .panels
            .host_mut::<ButtonBarPanel>(&ButtonBarPanel::panel_id())
        {
            bars.open(
                paths.config_dir(),
                paths.data_dir(),
                app.session_lock.vault_slot(),
            );
            bars.set_unlock(app.session_lock.unlock_hub());
        }
        app.set_data_dirs(paths, &library_root);
        // Copies of server files opened from a browser; a killed run left its folders behind.
        let file_cache = FileCache::new(paths.data_dir().join("file-cache"));
        file_cache.clear_stale();
        app.files.use_cache(file_cache.clone());
        app.sftp.use_cache(file_cache);
        if let Some(panel) = app
            .panels
            .host_mut::<CommandPanel>(&CommandPanel::panel_id())
        {
            panel.open(paths.config_dir(), paths.data_dir());
        }
        app.sessions.open_system(
            paths.data_dir(),
            app.settings.effective(),
            app.session_lock.vault_slot(),
            Some(app.session_lock.unlock_hub()),
        );
        let prompts = app.sessions.prompt_task().map(Message::Session);
        app.rdp.open_system(
            paths.data_dir(),
            app.session_lock.vault_slot(),
            app.settings.effective().forbid_changed_identity_update,
        );
        app.rdp.use_chains(app.sessions.chain_source());
        let rdp_prompts = app.rdp.prompt_task().map(Message::Rdp);
        let automation = app.open_automation(paths, &library_root);
        let updates = app.start_updates(paths);
        // Read the OS light/dark mode once now; `subscription` reports later changes.
        let system_mode = system::theme().map(Message::SystemThemeMode);
        let system_motion = Self::read_system_motion();
        let dev = app.dev_start();
        RelaunchGuard::in_dir(paths.data_dir()).record_start(SystemTime::now());
        let after_reset = match GpuRelaunch::attempt_in(std::env::args_os()) {
            0 => Task::none(),
            _ => app.after_gpu_reset_start(),
        };
        (
            app,
            Task::batch([
                open,
                after_reset,
                system_mode,
                system_motion,
                panels_ready,
                session_tree_ready,
                dev,
                prompts,
                rdp_prompts,
                automation,
                updates,
                vault_requests,
            ]),
        )
    }

    /// Tells the user what went wrong reading the settings, opening the vault and moving an older install to
    /// protocol profiles, or that the move happened and where its snapshot is.
    fn notify_start_problems(
        &mut self,
        vault_problem: Option<String>,
        migration: &MigrationOutcome,
    ) {
        if let Some(reason) = self.settings.load_error() {
            self.sessions
                .notify(strings::settings_unreadable_at_start(reason));
        }
        if let Some(problem) = vault_problem {
            self.sessions.notify(strings::vault_open_failed(&problem));
        }
        if let Some(failure) = &migration.failure {
            self.sessions
                .notify(strings::protocol_profiles_upgrade_failed(
                    &failure.reason,
                    failure.snapshot.as_deref(),
                ));
        } else if (migration.sessions_rewritten > 0 || migration.profiles_seeded > 0)
            && let Some(snapshot) = &migration.snapshot
        {
            self.sessions
                .notify(strings::protocol_profiles_upgraded(snapshot));
        }
    }

    /// Gives the editors and the import and export service the folders they read and write.
    fn set_data_dirs(&mut self, paths: &AppPaths, library_root: &Path) {
        self.session_editors.set_data_dir(paths.data_dir());
        self.bulk_editors.set_data_dir(paths.data_dir());
        self.import_export
            .service_mut()
            .set_data_dir(paths.data_dir());
        self.import_export
            .service_mut()
            .set_library_root(library_root);
        self.import_export
            .service_mut()
            .set_config_dir(paths.config_dir());
        self.profile_editors.set_data_dir(paths.data_dir());
    }

    /// Hands the scripting host the settings it follows, opens it on the script library and
    /// starts the local API and the start-up triggers.
    fn open_automation(&mut self, paths: &AppPaths, library_root: &Path) -> Task<Message> {
        self.automation
            .set_scrollback_cap(self.settings.effective().terminal_scrollback_cap);
        self.automation
            .set_script_secrets_forbidden(self.settings.effective().forbid_script_secrets);
        self.automation
            .set_triggers_forbidden(self.settings.effective().forbid_script_triggers);
        self.apply_pause_script_triggers();
        self.automation
            .set_unlock_hub(self.session_lock.unlock_hub());
        // Before `open`, which lists the scripts with the state set here.
        let _ = self.apply_builtin_scripts();
        let automation = self
            .automation
            .open(
                paths.data_dir(),
                paths.config_dir(),
                library_root,
                *self.settings.locked(),
                PolicyBaseline::from_settings(self.settings.effective(), self.settings.locked()),
                self.session_lock.vault_slot(),
                &mut self.panels,
            )
            .map(Message::Automation);
        self.sync_local_api();
        self.sync_local_shells();
        for event in self.trigger_events.start(self.session_lock.state()) {
            self.automation.trigger_event(event);
        }
        self.automation
            .set_result_window(self.settings.effective().script_result_window);
        self.automation
            .set_builtin_runs_allowed(self.settings.effective().allow_builtin_script_runs);
        automation
    }

    /// What development builds start with: the remote display demo and the quick connect of
    /// debug builds, and the screenshot run.
    fn dev_start(&mut self) -> Task<Message> {
        #[cfg(debug_assertions)]
        let demo = Task::batch([
            self.windows.dev_demo().map(Message::Windows),
            self.dev_quick_connect(),
        ]);
        #[cfg(not(debug_assertions))]
        let demo = Task::none();
        #[cfg(feature = "screenshots")]
        let capture = if self.screenshots.is_some() {
            self.screenshot_start()
        } else {
            Task::none()
        };
        #[cfg(not(feature = "screenshots"))]
        let capture = Task::none();
        Task::batch([demo, capture])
    }

    /// The start after a graphics device loss: the saved tabs are reopened without the offer
    /// banner, and the user is told why. Unsaved editor changes could not be saved without
    /// drawing and are gone.
    pub(super) fn after_gpu_reset_start(&mut self) -> Task<Message> {
        let main = self.windows.main_window();
        let others = self.windows.windows_offering_restore();
        let restore = std::iter::once(main).chain(others).map(|window| {
            self.update(Message::Windows(window_modes::Message::Workspace(
                window,
                workspace::Message::RestoreAccepted,
            )))
        });
        let restore = Task::batch(restore.collect::<Vec<_>>());
        self.sessions
            .notify(strings::RESTARTED_AFTER_GPU_RESET.to_owned());
        restore
    }

    /// Starts the update service. A screenshot run gets the fixture service instead, so nothing is
    /// checked and the update window shows a fixed offer (`dev_screenshots`).
    fn start_updates(&mut self, paths: &AppPaths) -> Task<Message> {
        #[cfg(feature = "screenshots")]
        if self.screenshots.is_some() {
            self.updates
                .attach_fixture(dev_screenshots::update_fixture(), paths);
            return Task::none();
        }
        self.updates
            .start(
                paths,
                self.settings.effective(),
                self.settings.locked(),
                self.session_lock.vault_slot(),
            )
            .map(Message::Updates)
    }

    /// Builds the app from already loaded parts, returning the task that opens the main window.
    pub(super) fn with_parts(
        mut settings: SettingsModel,
        themes: ThemeCatalog,
        vault: VaultAtStart,
        mut window_states: ChildWindows,
    ) -> (Self, Task<Message>) {
        window_states.set_remembered(&settings.effective().windows_not_remembered);
        settings.set_custom_themes(themes.custom_names());
        settings.set_broken_themes(themes.error_paths());
        let theme_store = ThemeStore::new(settings.config_dir());
        let escape_policy = SharedEscapePolicy::new(settings.escape_policy());
        let (mut windows, open) = WindowModes::with_title_bar(
            settings.effective().window_mode,
            settings.effective().title_bar,
            escape_policy.clone(),
            window_states,
        );
        // Closing the main window waits for the scripts that run at exit.
        windows.hold_exit(true);
        let mut panels = Panels::default();
        let mut tree = SessionTree::new();
        tree.set_confirm_connect_above(settings.effective().connect_confirm_above);
        tree.set_history_max(settings.effective().history_max);
        if let Err(err) = panels.register(tree, Slot::Left) {
            tracing::error!(error = %err, "the session tree panel could not be registered");
        }
        if let Err(err) = panels.register(CommandPanel::new(), Slot::Bottom) {
            tracing::error!(error = %err, "the send panel could not be registered");
        }
        if let Err(err) = panels.register(ButtonBarPanel::default(), Slot::Bottom) {
            tracing::error!(error = %err, "the button bar panel could not be registered");
        }
        if let Err(err) = panels.register(ScriptsPanel::default(), Slot::Bottom) {
            tracing::error!(error = %err, "the scripts panel could not be registered");
        }
        if let Err(err) = panels.register(SftpLauncher::default(), Slot::Bottom) {
            tracing::error!(error = %err, "the SFTP launcher panel could not be registered");
        }
        let mut sessions = Sessions::new(escape_policy.clone());
        sessions.set_tracker(windows.live_tracker().clone());
        sessions.set_mouse_settings(&settings.effective().mouse, &mut windows);
        TipDelay::set_global(settings.effective().tooltip_delay_ms);
        MarkOfTheWeb::set_user_downloads(settings.effective().mark_downloads);
        chrome_keys::ConnectBarChordSetting::set_global(settings.effective().connect_bar_chord);
        let mut session_lock = SessionLock::at_start(vault);
        session_lock.apply_settings(settings.effective());
        // Fixed until the app ends: no vault can be created over one that could not be opened.
        let vault_unopened = session_lock.vault_slot().is_unopened();
        settings.set_vault_unopened(vault_unopened);
        let mut profile_editors = ProfileEditors::default();
        profile_editors.set_vault_unopened(vault_unopened);
        let mut rdp = RdpSessions::default();
        rdp.set_tracker(windows.live_tracker().clone());
        // Debug builds with TRANSITUS_DEV_REMOTE_DISPLAY_DEMO=1 only.
        super::remote_display_demo::register(&mut panels);
        let app = Self {
            sessions,
            windows,
            escape_policy,
            settings,
            keymaps_filter: Default::default(),
            themes,
            theme_store,
            system_mode: Mode::None,
            system_contrast: SystemContrast::default(),
            session_lock,
            panels,
            session_editors: SessionEditors::default(),
            bulk_editors: BulkEditors::default(),
            import_export: ImportExportWindow::default(),
            profile_editors,
            theme_editors: ThemeEditors::default(),
            viewers: Viewers::default(),
            failure_details: FailureDetails::default(),
            script_windows: ScriptWindows::default(),
            session_warning_windows: SessionWarningWindows::default(),
            session_detail_windows: SessionDetailsWindows::default(),
            live_forward_windows: LiveForwardWindows::default(),
            folder_picker: None,
            one_time_dialog: None,
            one_time: OneTimeQueue::default(),
            file_picker: NativePicker::shared(),
            sftp: SftpHost::default(),
            session_sftp: SessionSftp::default(),
            vnc: crate::vnc::VncSessions::default(),
            files: FileSessions::default(),
            rdp,
            automation: Automation::default(),
            trigger_events: TriggerEvents::default(),
            trigger_failures: TriggerFailures::default(),
            updates: Updates::default(),
            connect_bar: ConnectBar::new(TOOLBAR_CONNECT_ID),
            toolbar_focused: false,
            system_motion: SystemMotion::default(),
            glow: updates::GlowPulse::default(),
            allowed_scripts_watch: Default::default(),
            scheduled_watch: Default::default(),
            scheduled_stale: true,
            name_click_timer: false,
            paste_reviews: PasteReviews::default(),
            pending_close: None,
            auto_close: auto_close::AutoClose::default(),
            view_menu: ContextMenuState::new(layout::VIEW_BUTTON),
            view_menu_by_chord: false,
            graphics: GraphicsSignals::default(),
            log: None,
            render_health: RenderHealth::new(),
            dismissed_warnings: HashMap::new(),
            update_timing: crate::update_timing::UpdateTiming::default(),
            #[cfg(feature = "screenshots")]
            screenshots: None,
            #[cfg(feature = "screenshots")]
            screenshot_tabs: HashMap::new(),
            #[cfg(test)]
            window_passes: 0,
        };
        (app, open.map(Message::Windows))
    }

    /// With `TRANSITUS_DEV_QUICK_CONNECT=<ssh|telnet>:<host>:<port>` (debug builds), quick
    /// connects at startup, so the session path can be smoke-tested without clicking.
    #[cfg(debug_assertions)]
    fn dev_quick_connect(&mut self) -> Task<Message> {
        use crate::session::spec::SessionKey;

        let Ok(target) = std::env::var("TRANSITUS_DEV_QUICK_CONNECT") else {
            return Task::none();
        };
        match format!("quick:{target}").parse::<SessionKey>() {
            Ok(SessionKey::Quick(request)) => {
                tracing::info!(?request, "development quick connect");
                self.session_tree_action(session_tree::Action::QuickConnect(request))
            }
            _ => {
                tracing::warn!("TRANSITUS_DEV_QUICK_CONNECT is not <protocol>:<host>:<port>");
                Task::none()
            }
        }
    }

    /// Keeps the main window's terminals off the keyboard while a panel has focus, and hands
    /// what the windows' workspaces report to the sessions (resize the remote side, tear down
    /// on `TabClosed` from any window, reconnect a restored layout).
    pub(super) fn after_windows_changed(&mut self) -> Task<Message> {
        #[cfg(test)]
        {
            self.window_passes += 1;
        }
        self.reconcile_windows();
        // The toolbar holds the keyboard like a focused panel does.
        self.windows
            .set_panel_focus(self.panels.holds_keyboard() || self.toolbar_has_focus());
        self.refresh_command_panel();
        self.refresh_connect_matches();
        self.refresh_tab_session_marks();
        let tabs = self.reconcile_tabs();
        // Closed monitor windows end their RDP session and their VNC split.
        let closed = self.windows.take_closed_monitor_groups();
        self.rdp.monitor_groups_closed(&closed);
        self.vnc.monitor_groups_closed(&closed, &mut self.windows);
        Task::batch([tabs, self.reconcile_panels()])
    }

    /// Drops the state of the dialog windows that closed.
    fn reconcile_windows(&mut self) {
        // A viewer whose window closed gives up its file's data.
        let windows = &self.windows;
        self.viewers
            .retain_open(|window| windows.role(window) == Some(WindowRole::FileViewer));
        self.failure_details
            .retain_open(|window| windows.role(window) == Some(WindowRole::FailureDetail));
        self.script_windows.retain_open(|window| {
            matches!(
                windows.role(window),
                Some(WindowRole::ScriptProperties | WindowRole::ScriptRun | WindowRole::ScriptBulk)
            )
        });
        self.session_warning_windows
            .retain_open(|window| windows.role(window) == Some(WindowRole::SessionWarnings));
        self.session_detail_windows
            .retain_open(|window| windows.role(window) == Some(WindowRole::SessionDetails));
        self.live_forward_windows
            .retain_open(|window| windows.role(window) == Some(WindowRole::LiveForwards));
    }

    /// Carries out what the windows' workspaces reported since the last pass.
    fn reconcile_tabs(&mut self) -> Task<Message> {
        let tasks: Vec<_> = self
            .windows
            .take_events()
            .into_iter()
            .map(|(window, event)| self.workspace_event(window, event))
            .collect();
        Task::batch(tasks)
    }

    /// Carries out one event of `window`'s workspace: connects, tab menu actions, viewers,
    /// failure details and held tabs here, the rest in the session integrations
    /// ([`Self::session_workspace_event`]).
    fn workspace_event(&mut self, window: window::Id, event: workspace::Event) -> Task<Message> {
        // A tile's connect prompt: the new tab opens in that window's focused tile, which
        // is the prompt's. Every connect hands its file tabs on in a pass of its own, so
        // the target holds for them too. A connect that waits for a vault unlock opens
        // later, wherever the mode puts it.
        let action = match &event {
            workspace::Event::OpenSession(id) => Some(session_tree::Action::Connect(*id)),
            workspace::Event::ConnectRequested(request) => {
                Some(session_tree::Action::QuickConnect(request.clone()))
            }
            _ => None,
        };
        if let Some(action) = action {
            self.windows.set_open_target(Some(window));
            let task = self.unlock_or_session_tree_action(action);
            self.windows.set_open_target(None);
            return task;
        }
        // A tab's menu: the protocol modules do not see it.
        if let workspace::Event::TabAction { tab, action } = &event {
            return self.tab_action(*tab, *action);
        }
        // A file-manager tab shows a file on this computer in a viewer window.
        if let workspace::Event::ViewFile(request) = event {
            return self.open_viewer(request);
        }
        // A file-manager tab's resize ended: the saved layout keeps the sizes.
        if let workspace::Event::FilesResized(prefs) = event {
            self.panels.set_files_split(prefs);
            return Task::none();
        }
        // `Details` on a failed tab opens the whole report in a window of its own.
        if let workspace::Event::FailureDetail { tab, report } = event {
            return self.open_failure_detail(tab, report);
        }
        // `Open settings` on a failed tab shows the setting that refused the connection.
        if let workspace::Event::OpenSettings(row) = event {
            return self.open_settings_at(row);
        }
        // Cancel script on a held tab's card asks its run to stop.
        if let workspace::Event::CancelHold { tab } = event {
            self.automation.cancel_hold(
                tab,
                self.panels
                    .host_mut::<ScriptsPanel>(&ScriptsPanel::panel_id()),
            );
            return Task::none();
        }
        // Closing held tabs or several live sessions waits for the answer; a newer question
        // replaces an older one.
        if let workspace::Event::CloseConfirmRequested {
            request,
            held,
            live,
        } = event
        {
            self.pending_close = Some(PendingClose::new(window, request, held, live));
            return popup::focus(close_confirm::SCOPE);
        }
        // Enter in a disconnected terminal reconnects it like the menu's Reconnect.
        if let workspace::Event::ReconnectRequested { tab } = &event {
            return self.tab_action(*tab, TabAction::Reconnect);
        }
        self.session_workspace_event(window, event)
    }

    /// Hands a workspace event to the session integrations: a closed tab's SFTP panel, file
    /// tab and script holds, then VNC, RDP and the terminal sessions.
    fn session_workspace_event(
        &mut self,
        window: window::Id,
        event: workspace::Event,
    ) -> Task<Message> {
        let mut tasks = Vec::new();
        if let workspace::Event::TabClosed { tab, .. } = &event {
            tasks.push(
                self.session_sftp
                    .close(*tab, &mut self.sftp, &mut self.panels),
            );
            self.files.tab_closed(*tab);
            self.automation.tab_closed(
                *tab,
                self.panels
                    .host_mut::<ScriptsPanel>(&ScriptsPanel::panel_id()),
            );
        }
        // VNC tabs raise the same remote display events as RDP ones.
        tasks.push(
            self.vnc
                .on_workspace_event(&event, &mut self.windows)
                .map(Message::Vnc),
        );
        // A restored RDP or VNC tab that needs the locked vault waits for the unlock dialog
        // (`resume`); the terminals below restore now.
        let mut restore_waits = false;
        if matches!(event, workspace::Event::LayoutRestored) {
            if let Some(unlock) = self.defer_restore(window) {
                restore_waits = true;
                tasks.push(unlock);
            } else {
                tasks.push(self.vnc_restore(window));
            }
        }
        // Remote display requests, closed and restored RDP tabs.
        if !restore_waits {
            let rdp = self.rdp.on_workspace_event(
                window,
                event.clone(),
                self.settings.effective(),
                self.settings.locked(),
                &mut self.windows,
            );
            tasks.push(self.run_effects(rdp, Message::Rdp));
        }
        let effects = self.sessions.on_workspace_event(
            window,
            event,
            self.settings.effective(),
            self.settings.locked(),
            &mut self.windows,
        );
        tasks.push(self.run_effects(effects, Message::Session));
        Task::batch(tasks)
    }

    /// Brings the panels in step with the sessions: the SFTP panels, the file-manager tabs the
    /// sessions resolved, the button bar's target and the SFTP launcher's.
    fn reconcile_panels(&mut self) -> Task<Message> {
        // Panels of connections that ended (disconnect, lost connection) or were replaced.
        let sftp = self
            .session_sftp
            .reconcile(&self.sessions, &mut self.sftp, &mut self.panels);
        let files = self.open_file_sessions();
        self.sync_button_bar();
        self.sync_sftp_launcher();
        Task::batch([sftp, files])
    }
}
