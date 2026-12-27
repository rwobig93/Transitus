//! Handling the messages of the settings screen and saving its edits.

use super::*;

impl SettingsModel {
    /// The edit that sets the install window to `window`, when the mode is Automatic and the
    /// window can be built.
    pub(super) fn window_edit(
        &self,
        start: Option<ClockChoice>,
        end: Option<ClockChoice>,
        days: Option<Weekdays>,
    ) -> Option<Edit> {
        let UpdateMode::Auto { install_window } = &self.effective.update_mode else {
            return None;
        };
        let start = start.unwrap_or_else(|| ClockChoice::start_of(install_window));
        let end = end.unwrap_or_else(|| ClockChoice::end_of(install_window));
        match TimeWindow::try_new(
            u32::from(start.hour),
            u32::from(start.minute),
            u32::from(end.hour),
            u32::from(end.minute),
        ) {
            Ok(window) => Some(Edit::UpdateMode(UpdateMode::Auto {
                install_window: window.with_days(days.unwrap_or(install_window.days)),
            })),
            Err(err) => {
                tracing::warn!(error = %err, "ignored an invalid install window");
                None
            }
        }
    }

    pub fn update(&mut self, message: Message) {
        let message = match message {
            // Switching the window mode may ask first, so its reset is the same request.
            Message::ResetRow(RowId::WindowMode) => {
                Message::WindowModeSelected(UserSettings::default().window_mode)
            }
            Message::ResetRow(row) => {
                for edit in Edit::defaults_for(row).unwrap_or_default() {
                    self.apply(edit);
                }
                return;
            }
            message => message,
        };
        let result = self
            .update_navigation(message)
            .or_else(|message| self.update_display(message))
            .or_else(|message| self.update_scripts(message))
            .or_else(|message| self.update_updates_and_vault(message))
            .or_else(|message| self.update_fields_and_panels(message))
            .or_else(|message| self.update_ssh_and_proxy(message));
        match result {
            Ok(Some(edit)) => self.apply(edit),
            Ok(None) => {}
            Err(message) => tracing::error!(?message, "a settings message has no handler"),
        }
    }

    /// Moving between sections, searching and opening folders and links.
    fn update_navigation(&mut self, message: Message) -> Result<Option<Edit>, Message> {
        match message {
            Message::SectionSelected(section) => {
                if self.sections().contains(&section) {
                    self.selected = section;
                }
            }
            Message::SectionStepped(key) | Message::SearchStepped(key) => {
                self.step_section(key);
            }
            Message::SearchChanged(text) => {
                self.filter.set(text);
                self.keep_selection_listed();
            }
            Message::SearchCleared => {
                self.filter.clear();
            }
            Message::FocusSearch => {}
            Message::OpenFolder(kind) => {
                self.open_folder(kind);
            }
            Message::OpenLink(link) => {
                self.open_link(link);
            }
            Message::OpenImportExport(direction) => {
                if direction.is_available() {
                    self.requests
                        .push(SettingsRequest::OpenImportExport(direction));
                }
            }
            other => return Err(other),
        }
        Ok(None)
    }

    /// Themes, the window and the numeric limits.
    fn update_display(&mut self, message: Message) -> Result<Option<Edit>, Message> {
        let edit = match message {
            Message::ThemeSelected(theme) => Edit::Theme(theme),
            Message::CustomThemeSelected(id) => {
                if !self.knows_custom_theme(&id) {
                    tracing::warn!(%id, "ignored the selection of an unknown custom theme");
                    return Ok(None);
                }
                Edit::CustomTheme(id)
            }
            Message::NewCustomTheme => {
                self.requests.push(SettingsRequest::OpenThemeEditor(None));
                return Ok(None);
            }
            Message::EditCustomTheme(id) => {
                if self.knows_custom_theme(&id) {
                    self.requests
                        .push(SettingsRequest::OpenThemeEditor(Some(id)));
                }
                return Ok(None);
            }
            Message::DeleteCustomTheme(id) => {
                if self.knows_custom_theme(&id) {
                    self.pending_theme_delete = Some(PendingThemeDelete::Theme(id));
                }
                return Ok(None);
            }
            Message::DeleteBrokenTheme(path) => {
                if self.knows_broken_theme(&path) {
                    self.pending_theme_delete = Some(PendingThemeDelete::File(path));
                }
                return Ok(None);
            }
            Message::DeleteThemeConfirmed => {
                if let Some(pending) = self.pending_theme_delete.take() {
                    self.requests.push(match pending {
                        PendingThemeDelete::Theme(id) => SettingsRequest::DeleteTheme(id),
                        PendingThemeDelete::File(path) => SettingsRequest::DeleteThemeFile(path),
                    });
                }
                return Ok(None);
            }
            Message::DeleteThemeCancelled => {
                self.pending_theme_delete = None;
                return Ok(None);
            }
            Message::WindowModeSelected(mode) => {
                if self.is_editable(RowId::WindowMode) && mode != self.effective.window_mode {
                    self.window_mode_request = Some(mode);
                }
                return Ok(None);
            }
            Message::TitleBarSelected(style) => Edit::TitleBar(style),
            Message::TooltipDelayEdited(draft) => {
                if self.is_editable(RowId::TooltipDelay) {
                    self.tooltip.edit(draft);
                }
                return Ok(None);
            }
            Message::TooltipDelaySubmitted => {
                if !self.is_editable(RowId::TooltipDelay) {
                    return Ok(None);
                }
                match self.tooltip.submit(TooltipDelayMs::parse) {
                    Some(value) => Edit::TooltipDelay(value),
                    None => return Ok(None),
                }
            }
            Message::KeepaliveMissLimitEdited(draft) => {
                if self.is_editable(RowId::KeepaliveMissLimit) {
                    self.keepalive.edit(draft);
                }
                return Ok(None);
            }
            Message::KeepaliveMissLimitSubmitted => {
                if !self.is_editable(RowId::KeepaliveMissLimit) {
                    return Ok(None);
                }
                match self.keepalive.submit(KeepaliveMissLimit::parse) {
                    Some(value) => Edit::KeepaliveMissLimit(value),
                    None => return Ok(None),
                }
            }
            Message::ConnectConfirmEdited(draft) => {
                if self.is_editable(RowId::ConnectConfirm) {
                    self.connect_confirm.edit(draft);
                }
                return Ok(None);
            }
            Message::ConnectConfirmSubmitted => {
                if !self.is_editable(RowId::ConnectConfirm) {
                    return Ok(None);
                }
                match self.connect_confirm.submit(ConnectConfirmAbove::parse) {
                    Some(value) => Edit::ConnectConfirm(value),
                    None => return Ok(None),
                }
            }
            Message::HistoryMaxEdited(draft) => {
                if self.is_editable(RowId::HistoryMax) {
                    self.history_max.edit(draft);
                }
                return Ok(None);
            }
            Message::HistoryMaxSubmitted => {
                if !self.is_editable(RowId::HistoryMax) {
                    return Ok(None);
                }
                match self.history_max.submit(HistoryMax::parse) {
                    Some(value) => Edit::HistoryMax(value),
                    None => return Ok(None),
                }
            }
            other => return Err(other),
        };
        Ok(Some(edit))
    }

    /// The PKCS#11 module, the script library and the local API.
    fn update_scripts(&mut self, message: Message) -> Result<Option<Edit>, Message> {
        let edit = match message {
            Message::HistoryClearOnExitToggled(on) => Edit::HistoryClearOnExit(on),
            Message::MarkDownloadsToggled(on) => Edit::MarkDownloads(on),
            Message::UseX11Toggled(on) => Edit::UseX11(on),
            Message::ConnectBarChordSelected(chord) => Edit::ConnectBarChord(chord),
            Message::WindowMemoryToggled(kind, remembered) => Edit::WindowMemory(kind, remembered),
            Message::WindowMemoryAll(remembered) => {
                if !self.is_editable(RowId::WindowMemory)
                    || !self.window_memory_all_changes(remembered)
                {
                    return Ok(None);
                }
                Edit::WindowMemoryAll(remembered)
            }
            Message::ResultWindowSelected(setting) => Edit::ResultWindow(setting),
            Message::BuiltinScriptsToggled(enabled) => Edit::BuiltinScripts(enabled),
            Message::BuiltinScriptRunsToggled(allowed) => Edit::BuiltinScriptRuns(allowed),
            Message::GraphicsBackendSelected(backend) => Edit::GraphicsBackend(backend),
            Message::LogLevelSelected(level) => Edit::LogLevel(level),
            Message::PauseScriptTriggersToggled(paused) => Edit::PauseScriptTriggers(paused),
            Message::Osc52Selected(policy) => Edit::Osc52(policy),
            Message::Pkcs11Edited(draft) => {
                if self.is_editable(RowId::Pkcs11Module) {
                    self.pkcs11_draft = draft;
                    self.pkcs11_invalid = None;
                }
                return Ok(None);
            }
            Message::Pkcs11Submitted => {
                let path = self.pkcs11_draft.trim();
                let path = (!path.is_empty()).then(|| PathBuf::from(path));
                if let Some(problem) = Pkcs11ModuleSetting::new(path.as_deref()).problem() {
                    self.pkcs11_invalid = Some(match problem {
                        Pkcs11PathProblem::NotAbsolute(_) => strings::NOTE_PKCS11_NOT_ABSOLUTE,
                        Pkcs11PathProblem::Network(_) => strings::NOTE_PKCS11_NETWORK,
                    });
                    return Ok(None);
                }
                Edit::Pkcs11(path)
            }
            Message::ScriptLibraryEdited(draft) => {
                if self.is_editable(RowId::ScriptLibraryDir) {
                    self.script_library_draft = draft;
                }
                return Ok(None);
            }
            Message::ScriptLibrarySubmitted => {
                Edit::ScriptLibraryDir(ScriptLibraryDraft::parse(&self.script_library_draft))
            }
            Message::ScriptLibraryBrowse => {
                if self.is_editable(RowId::ScriptLibraryDir) {
                    let from = ScriptLibraryDraft::parse(&self.script_library_draft)
                        .or_else(|| self.effective.script_library_dir.clone());
                    self.requests.push(SettingsRequest::PickScriptLibrary(from));
                }
                return Ok(None);
            }
            Message::ScriptLibraryPicked(picked) => {
                let Some(folder) = picked else {
                    return Ok(None);
                };
                self.script_library_draft = path_text(Some(&folder));
                Edit::ScriptLibraryDir(Some(folder))
            }
            Message::LocalApiToggled(enabled) => Edit::LocalApi(enabled),
            Message::LocalApiScriptIdentitiesToggled(on) => Edit::LocalApiScriptIdentities(on),
            Message::OpenProtocolProfiles => {
                self.requests.push(SettingsRequest::OpenProtocolProfiles);
                return Ok(None);
            }
            other => return Err(other),
        };
        Ok(Some(edit))
    }

    /// Updates, the vault lock and the typography.
    fn update_updates_and_vault(&mut self, message: Message) -> Result<Option<Edit>, Message> {
        let edit = match message {
            Message::UpdateChecksToggled(on) => Edit::UpdateChecks(on),
            Message::UpdateModeSelected(kind) => {
                if kind == UpdateModeKind::of(&self.effective.update_mode) {
                    return Ok(None);
                }
                Edit::UpdateMode(match kind {
                    UpdateModeKind::Notify => UpdateMode::Notify,
                    UpdateModeKind::Automatic => UpdateMode::Auto {
                        install_window: DEFAULT_INSTALL_WINDOW,
                    },
                })
            }
            Message::UpdateWindowStartSelected(start) => {
                let Some(edit) = self.window_edit(Some(start), None, None) else {
                    return Ok(None);
                };
                edit
            }
            Message::UpdateWindowEndSelected(end) => {
                let Some(edit) = self.window_edit(None, Some(end), None) else {
                    return Ok(None);
                };
                edit
            }
            Message::UpdateWindowDayToggled(day) => {
                let UpdateMode::Auto { install_window } = &self.effective.update_mode else {
                    return Ok(None);
                };
                let Some(days) = install_window.days.toggled(day) else {
                    return Ok(None);
                };
                let Some(edit) = self.window_edit(None, None, Some(days)) else {
                    return Ok(None);
                };
                edit
            }
            Message::CheckForUpdates => {
                // The button is disabled while it cannot work; a stray message is dropped too.
                if self.is_editable(RowId::UpdateCheckNow) && self.effective.updates_enabled {
                    self.check_request = true;
                }
                return Ok(None);
            }
            Message::RevokeAllowedScript(identity) => {
                if self
                    .allowed_scripts
                    .iter()
                    .any(|script| script.identity == identity)
                {
                    self.requests
                        .push(SettingsRequest::RevokeAllowedScript(identity));
                }
                return Ok(None);
            }
            Message::ScheduledToggled(trigger, enabled) => {
                if self.scheduled.contains(&trigger) {
                    self.requests
                        .push(SettingsRequest::SetScheduledEnabled(trigger, enabled));
                }
                return Ok(None);
            }
            Message::RemoveScheduled(trigger) => {
                if self.scheduled.contains(&trigger) {
                    self.requests
                        .push(SettingsRequest::RemoveScheduled(trigger));
                }
                return Ok(None);
            }
            Message::UpdateNow => {
                if self.updates.available.is_some() {
                    self.requests.push(SettingsRequest::OpenUpdateWindow);
                }
                return Ok(None);
            }
            Message::VaultIdleLockSelected(IdleLockChoice(minutes)) => Edit::VaultIdleLock(minutes),
            Message::VaultScreenLockToggled(on) => Edit::VaultScreenLock(on),
            Message::CollapseSessionListOnOpenToggled(on) => Edit::CollapseSessionListOnOpen(on),
            Message::EditorCollapseSectionsToggled(on) => Edit::EditorCollapseSections(on),
            Message::EditorExpandOnSearchToggled(on) => Edit::EditorExpandOnSearch(on),
            Message::CloseTabOnDisconnectToggled(on) => Edit::CloseTabOnDisconnect(on),
            Message::ConfirmCloseLiveSessionsToggled(on) => Edit::ConfirmCloseLiveSessions(on),
            Message::ClearScrollbackOnReconnectToggled(on) => Edit::ClearScrollbackOnReconnect(on),
            Message::UiFontFamilySelected(family) => Edit::UiFontFamily(family),
            Message::TerminalFontFamilySelected(family) => Edit::TerminalFontFamily(family),
            Message::BoldIsBrightToggled(on) => Edit::BoldIsBright(on),
            Message::BoldWeightToggled(on) => Edit::BoldWeight(on),
            Message::ZoomResetShortcutToggled(on) => Edit::ZoomResetShortcut(on),
            other => return Err(other),
        };
        Ok(Some(edit))
    }

    /// Session logs, the number rows, panel opening and the send defaults.
    fn update_fields_and_panels(&mut self, message: Message) -> Result<Option<Edit>, Message> {
        let edit = match message {
            Message::NumberEdited(field, draft) => {
                if self.is_editable(field.row()) {
                    self.number_drafts.edit(field, draft);
                }
                return Ok(None);
            }
            Message::NumberSubmitted(field) => match field.parse(self.number_drafts.text(field)) {
                Some(value) => Edit::Number(field, value),
                None => {
                    self.number_drafts.refuse(field);
                    return Ok(None);
                }
            },
            Message::SessionLogRetentionEdited(draft) => {
                if self.is_editable(RowId::SessionLogRetention) {
                    self.retention.edit(draft);
                }
                return Ok(None);
            }
            Message::SessionLogRetentionSubmitted => {
                if !self.is_editable(RowId::SessionLogRetention) {
                    return Ok(None);
                }
                match self.retention.submit(RetentionDays::parse) {
                    Some(value) => Edit::SessionLogRetention(value),
                    None => return Ok(None),
                }
            }
            Message::AppLogRetentionEdited(draft) => {
                if self.is_editable(RowId::AppLogRetention) {
                    self.app_retention.edit(draft);
                }
                return Ok(None);
            }
            Message::AppLogRetentionSubmitted => {
                if !self.is_editable(RowId::AppLogRetention) {
                    return Ok(None);
                }
                match self.app_retention.submit(RetentionDays::parse) {
                    Some(value) => Edit::AppLogRetention(value),
                    None => return Ok(None),
                }
            }
            Message::SessionLogNameFormatEdited(draft) => {
                if self.is_editable(RowId::SessionLogNameFormat) {
                    self.name_format_draft = draft;
                    self.name_format_error = None;
                }
                return Ok(None);
            }
            Message::SessionLogNameFormatSubmitted => {
                let format = self.name_format_draft.trim();
                if format.is_empty() {
                    Edit::SessionLogNameFormat(None)
                } else if let Err(err) = validate_template(format) {
                    self.name_format_error = Some(err.to_string());
                    return Ok(None);
                } else {
                    Edit::SessionLogNameFormat(Some(format.to_owned()))
                }
            }
            Message::OpenLogFormatHelp => {
                self.requests.push(SettingsRequest::OpenLogFormatHelp);
                return Ok(None);
            }
            Message::SessionListOpenOnSelected(open_on) => {
                self.session_list_open_on = open_on;
                self.requests
                    .push(SettingsRequest::PanelOpenOn(Slot::Left, open_on));
                return Ok(None);
            }
            Message::DrawerOpenOnSelected(open_on) => {
                self.drawer_open_on = open_on;
                self.requests
                    .push(SettingsRequest::PanelOpenOn(Slot::Bottom, open_on));
                return Ok(None);
            }
            Message::FolderModeSelected(mode) => {
                self.folder_mode = mode;
                self.requests.push(SettingsRequest::FolderMode(mode));
                return Ok(None);
            }
            Message::SendLineEndingSelected(ending) => {
                self.request_send_defaults(SendDefaults {
                    ending,
                    ..self.send
                });
                return Ok(None);
            }
            Message::SendThresholdEdited(draft) => {
                self.threshold_draft = draft;
                self.threshold_invalid = false;
                return Ok(None);
            }
            Message::SendThresholdSubmitted => {
                match SendDefaults::parse_threshold(&self.threshold_draft) {
                    Some(threshold) => {
                        self.threshold_invalid = false;
                        self.request_send_defaults(SendDefaults {
                            threshold,
                            ..self.send
                        });
                    }
                    None => self.threshold_invalid = true,
                }
                return Ok(None);
            }
            other => return Err(other),
        };
        Ok(Some(edit))
    }

    /// Host keys, the proxy, and reloading the file.
    fn update_ssh_and_proxy(&mut self, message: Message) -> Result<Option<Edit>, Message> {
        let edit = match message {
            Message::HostKeyTofuSelected(HostKeyChoice(choice)) => Edit::HostKeyTofu(choice),
            Message::HostKeyStrictKexSelected(HostKeyChoice(choice)) => {
                Edit::HostKeyStrictKex(choice)
            }
            Message::HostKeyLegacySelected(HostKeyChoice(choice)) => Edit::HostKeyLegacy(choice),
            Message::ProxyModeSelected(ProxyModeChoice::Custom) => {
                if self.is_editable(RowId::ProxyMode) {
                    self.proxy.set_custom(true);
                }
                return Ok(None);
            }
            Message::ProxyModeSelected(ProxyModeChoice::System) => {
                if !self.is_editable(RowId::ProxyMode) {
                    return Ok(None);
                }
                self.proxy.set_custom(false);
                if self.effective.proxy == ProxyMode::System {
                    return Ok(None);
                }
                Edit::Proxy(ProxyMode::System)
            }
            Message::ProxyKindSelected(kind) => {
                if self.is_editable(RowId::ProxyKind) {
                    self.proxy.set_kind(kind);
                }
                return Ok(None);
            }
            Message::ProxyVersionSelected(version) => {
                if self.is_editable(RowId::ProxyVersion) && self.proxy.shows_version() {
                    self.proxy.set_version(version);
                }
                return Ok(None);
            }
            Message::ProxyHostEdited(host) => {
                if self.is_editable(RowId::ProxyHost) {
                    self.proxy.edit(ProxyEdit::Host(host));
                }
                return Ok(None);
            }
            Message::ProxyPortEdited(port) => {
                if self.is_editable(RowId::ProxyPort) {
                    self.proxy.edit(ProxyEdit::Port(port));
                }
                return Ok(None);
            }
            Message::ProxyUserEdited(user) => {
                if self.is_editable(RowId::ProxyUser) {
                    self.proxy.edit(ProxyEdit::User(user));
                }
                return Ok(None);
            }
            Message::ProxyCredentialSelected(credential) => {
                if self.is_editable(RowId::ProxyCredential) && self.proxy.shows_credential() {
                    self.proxy.edit(ProxyEdit::Credential(credential));
                }
                return Ok(None);
            }
            Message::ProxyApplied => {
                if !self.is_editable(RowId::ProxyApply) || !self.proxy.is_custom() {
                    return Ok(None);
                }
                let Some(config) = self.proxy.config() else {
                    return Ok(None);
                };
                Edit::Proxy(ProxyMode::Custom(config))
            }
            Message::DescriptionPressed => return Ok(None),
            Message::Reload => {
                match self.reload() {
                    Ok(()) => self.load_error = None,
                    Err(err) => {
                        tracing::error!(error = %err, "settings could not be loaded");
                        self.load_error = Some(err.to_string());
                    }
                }
                return Ok(None);
            }
            other => return Err(other),
        };
        Ok(Some(edit))
    }

    pub(super) fn request_send_defaults(&mut self, defaults: SendDefaults) {
        self.send = defaults;
        self.requests.push(SettingsRequest::SendDefaults(defaults));
    }

    /// Saves `edit` unless its row cannot be edited, then reloads the resolved settings.
    pub(super) fn apply(&mut self, edit: Edit) {
        if !self.is_editable(edit.row()) {
            tracing::warn!(row = ?edit.row(), "ignored an edit of a read-only setting");
            return;
        }
        let log_level = self.effective.log_level;
        let typography = self.effective.typography.clone();
        match self.persist(&edit) {
            Ok(()) => {
                self.save_error = None;
                // Also follows a policy change picked up by the reload.
                if self.effective.log_level != log_level {
                    self.requests
                        .push(SettingsRequest::LogLevel(self.effective.log_level));
                }
                if self.effective.typography != typography {
                    self.requests.push(SettingsRequest::Typography);
                }
            }
            Err(err) => {
                if edit == Edit::Proxy(ProxyMode::System) {
                    // The mode list left Custom when System was picked.
                    self.proxy.set_custom(true);
                }
                self.save_failed(&err);
            }
        }
    }

    /// Logs why a change was not saved and keeps it for the screen.
    pub(super) fn save_failed(&mut self, err: &SettingsError) {
        tracing::error!(error = %err, "settings could not be saved");
        self.save_error = Some(match err {
            SettingsError::Store(StoreError::Lock(LockError::TimedOut(..))) => {
                strings::SETTINGS_IN_USE.to_owned()
            }
            _ => strings::settings_save_failed(&err.to_string()),
        });
    }

    pub(super) fn persist(&mut self, edit: &Edit) -> Result<(), SettingsError> {
        settings::open_store(&self.config_dir)?
            .with_lock_timeout(self.lock_wait)
            .update::<(), SettingsError, _>(|current| {
                let mut user = current.map(Loaded::into_value).unwrap_or_default();
                edit.apply_to(&mut user);
                Ok((user, ()))
            })?;
        self.reload()
    }

    /// Keeps what the user's file holds, to tell which rows differ from the default. A file
    /// that cannot be read leaves every row read-only, so the defaults stand in for it.
    pub(super) fn read_user_file(&mut self) {
        self.user = settings::open_store(&self.config_dir)
            .ok()
            .and_then(|store| store.load().ok())
            .map(Loaded::into_value)
            .unwrap_or_default();
    }

    /// Whether `row` offers Reset: it can be edited and the user's file holds something else
    /// than its default.
    pub(super) fn offers_reset(&self, row: RowId) -> bool {
        if !self.is_editable(row) {
            return false;
        }
        Edit::defaults_for(row).is_some_and(|edits| {
            let mut reset = self.user.clone();
            for edit in &edits {
                edit.apply_to(&mut reset);
            }
            reset != self.user
        })
    }

    /// Remembers the gates `new` makes stricter than the settings shown now.
    pub(super) fn note_tightened(&mut self, new: &EffectiveSettings) {
        for gate in PolicyTightening::between(&self.effective, new) {
            if !self.tightened.contains(&gate) {
                self.tightened.push(gate);
            }
        }
    }

    /// Reads the resolved settings again, so the screen and the app follow the file.
    pub(super) fn reload(&mut self) -> Result<(), SettingsError> {
        let (effective, locked, issues) = settings::load_effective(&self.config_dir)?;
        self.pkcs11_draft = path_text(effective.pkcs11_module_path.as_deref());
        self.pkcs11_invalid = None;
        self.script_library_draft = path_text(effective.script_library_dir.as_deref());
        self.retention
            .reset(RetentionDays::text(effective.session_log_retention_days));
        self.app_retention
            .reset(RetentionDays::text(effective.app_log_retention_days));
        self.name_format_draft = effective
            .session_log_name_format
            .clone()
            .unwrap_or_default();
        self.name_format_error = None;
        self.tooltip.reset(effective.tooltip_delay_ms.to_string());
        self.connect_confirm
            .reset(effective.connect_confirm_above.to_string());
        self.keepalive
            .reset(effective.keepalive_miss_limit.to_string());
        self.history_max.reset(effective.history_max.to_string());
        self.number_drafts = NumberDrafts::of(&effective);
        // A proxy being typed stays as typed unless the saved proxy changed.
        if effective.proxy != self.effective.proxy {
            self.proxy.follow(&effective.proxy);
        }
        self.note_tightened(&effective);
        self.read_user_file();
        self.effective = effective;
        self.locked = locked;
        self.policy_issues = issues;
        if !self.is_shown(self.selected) {
            self.selected = SettingsSection::first(false, false);
        }
        Ok(())
    }
}
