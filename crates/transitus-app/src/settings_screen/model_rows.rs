//! The rows the settings screen lists and their state.

use super::*;

impl SettingsModel {
    pub(super) fn is_editable(&self, row: RowId) -> bool {
        self.row_state(row) == RowState::Editable
    }

    pub(super) fn row_state(&self, row: RowId) -> RowState {
        // Set for a row another setting switches off: it stays visible with the reason.
        let mut switched_off = false;
        let locked = match row {
            RowId::Theme => self.locked.theme,
            RowId::WindowMode => self.locked.window_mode,
            RowId::Osc52Write => {
                self.locked.osc52_policy || self.escape_policy().is_osc52_enforced_deny()
            }
            RowId::Pkcs11Module => self.locked.pkcs11_module_path,
            RowId::LocalApi => self.locked.local_api_enabled,
            RowId::ConnectConfirm => self.locked.connect_confirm_above,
            RowId::CloseTabOnDisconnect => self.locked.close_tab_on_disconnect,
            RowId::ConfirmCloseLiveSessions => self.locked.confirm_close_live_sessions,
            RowId::ClearScrollbackOnReconnect => self.locked.clear_scrollback_on_reconnect,
            RowId::CollapseSessionListOnOpen => self.locked.collapse_session_list_on_open,
            RowId::EditorCollapseSections => self.locked.editor_collapse_sections,
            RowId::EditorExpandOnSearch => self.locked.editor_expand_on_search,
            RowId::PauseScriptTriggers => self.effective.forbid_script_triggers,
            RowId::GraphicsBackend => self.locked.graphics_backend,
            RowId::LogLevel => self.locked.log_level,
            RowId::VaultIdleLock => self.locked.vault_idle_lock_minutes,
            RowId::VaultScreenLock => self.locked.lock_vault_on_screen_lock,
            // No administrator policy governs these.
            RowId::LocalApiScriptIdentities
            | RowId::ScriptLibraryDir
            | RowId::ResultWindow
            | RowId::BuiltinScripts
            | RowId::BuiltinScriptRuns
            | RowId::TitleBar
            | RowId::TooltipDelay
            | RowId::KeepaliveMissLimit
            | RowId::HistoryMax
            | RowId::HistoryClearOnExit
            | RowId::MarkDownloads
            | RowId::UseX11
            | RowId::ConnectBarChord
            | RowId::WindowMemory
            | RowId::SessionLogRetention
            | RowId::AppLogRetention
            | RowId::UiFontFamily
            | RowId::UiFontSize
            | RowId::TerminalFontFamily
            | RowId::TerminalFontSize
            | RowId::LineHeight
            | RowId::LetterSpacing
            | RowId::BoldIsBright
            | RowId::BoldWeight
            | RowId::ZoomResetShortcut
            | RowId::ZoomMinPx
            | RowId::ZoomMaxPx
            | RowId::ZoomPercentPerNotch
            | RowId::SessionLogNameFormat => false,
            RowId::Osc52Read | RowId::TitleReport | RowId::TerminalReplies | RowId::Hyperlinks => {
                return RowState::Fixed;
            }
            // Panel preferences live in their own files, not in the settings file.
            RowId::SendLineEnding
            | RowId::SendConfirmThreshold
            | RowId::SessionListOpenOn
            | RowId::DrawerOpenOn
            | RowId::FolderState => {
                return RowState::Editable;
            }
            RowId::HostKeyTofu => self.locked.ssh_host_key_tofu,
            RowId::HostKeyStrictKex => self.locked.ssh_host_key_strict_kex,
            RowId::HostKeyLegacy => self.locked.ssh_host_key_legacy,
            RowId::ProxyMode
            | RowId::ProxyKind
            | RowId::ProxyVersion
            | RowId::ProxyHost
            | RowId::ProxyPort
            | RowId::ProxyUser
            | RowId::ProxyCredential
            | RowId::ProxyApply => self.locked.proxy,
            RowId::UpdateChecks => self.locked.background_checks,
            RowId::UpdateMode
            | RowId::UpdateWindowStart
            | RowId::UpdateWindowEnd
            | RowId::UpdateWindowDays => {
                switched_off = !self.effective.background_checks;
                self.locked.update_mode
            }
            RowId::UpdateInterval => self.locked.update_check_interval_hours,
            RowId::EscapeStrict => return RowState::AdminLocked,
            RowId::UpdatesOff => return RowState::AdminLocked,
            RowId::UpdateVersion | RowId::UpdateInstallType | RowId::UpdateLastCheck => {
                return RowState::Fixed;
            }
            // A manual check does not depend on the settings file, only on the service.
            RowId::UpdateCheckNow => {
                return if self.updates.check_now == CheckNow::Ready {
                    RowState::Editable
                } else {
                    RowState::Disabled
                };
            }
            // Listed only while an update is on offer; the update window does the rest.
            RowId::UpdateNow => return RowState::Editable,
            // A link to a web page: no request is made by the app, so no policy or error state
            // changes it.
            RowId::UpdateReleases => return RowState::Editable,
        };
        if locked {
            RowState::AdminLocked
        } else if self.load_error.is_some() || row == RowId::UpdateInterval {
            RowState::Fixed
        } else if switched_off {
            RowState::Disabled
        } else {
            RowState::Editable
        }
    }

    /// Everything the screen lists, in display order.
    pub fn rows(&self) -> Vec<Row> {
        let row = |id, label, value: String, status: Option<&'static str>| {
            self.row_for(id, label, value, status)
        };

        self.window_rows()
            .into_iter()
            .chain(self.terminal_policy_rows())
            .chain(self.script_rows())
            .chain(self.locked.escape_strict_mode.then(|| {
                row(
                    RowId::EscapeStrict,
                    strings::LABEL_ESCAPE_STRICT,
                    strings::on_off_label(self.effective.escape_strict_mode).to_owned(),
                    Some(strings::MANAGED_BY_ADMINISTRATOR),
                )
            }))
            .chain(self.update_rows())
            .chain(self.proxy_rows())
            .chain(std::iter::once(Row::new(
                RowId::KeepaliveMissLimit,
                strings::LABEL_KEEPALIVE_MISS_LIMIT,
                strings::keepalive_miss_limit_label(self.effective.keepalive_miss_limit),
                self.row_state(RowId::KeepaliveMissLimit),
                self.keepalive
                    .invalid
                    .then_some(strings::NOTE_KEEPALIVE_MISS_LIMIT_INVALID),
            )))
            .chain([
                row(
                    RowId::VaultIdleLock,
                    strings::LABEL_VAULT_IDLE_LOCK,
                    strings::vault_idle_lock_label(self.effective.vault_idle_lock_minutes),
                    Self::status_for(
                        self.row_state(RowId::VaultIdleLock),
                        strings::LOCKED_BY_POLICY,
                    ),
                ),
                row(
                    RowId::VaultScreenLock,
                    strings::LABEL_VAULT_SCREEN_LOCK,
                    strings::on_off_label(self.effective.lock_vault_on_screen_lock).to_owned(),
                    Self::status_for(
                        self.row_state(RowId::VaultScreenLock),
                        strings::LOCKED_BY_POLICY,
                    ),
                ),
            ])
            .chain(self.send_rows())
            .chain(self.panel_rows())
            .chain(self.tab_rows())
            .chain(self.history_rows())
            .chain(self.download_rows())
            .chain(self.mouse_rows())
            .chain(self.typography_rows())
            .chain(self.host_key_rows())
            .chain(std::iter::once(Row::new(
                RowId::SessionLogRetention,
                strings::LABEL_SESSION_LOG_RETENTION,
                strings::session_log_retention_label(self.effective.session_log_retention_days),
                self.row_state(RowId::SessionLogRetention),
                self.retention
                    .invalid
                    .then_some(strings::NOTE_SESSION_LOG_RETENTION_INVALID),
            )))
            .chain(std::iter::once(Row::new(
                RowId::AppLogRetention,
                strings::LABEL_APP_LOG_RETENTION,
                strings::app_log_retention_label(self.effective.app_log_retention_days),
                self.row_state(RowId::AppLogRetention),
                self.app_retention
                    .invalid
                    .then_some(strings::NOTE_SESSION_LOG_RETENTION_INVALID),
            )))
            .chain(std::iter::once(Row::new(
                RowId::SessionLogNameFormat,
                strings::LABEL_SESSION_LOG_NAME_FORMAT,
                strings::session_log_name_label(self.effective.session_log_name_format.as_deref()),
                self.row_state(RowId::SessionLogNameFormat),
                self.name_format_error
                    .is_some()
                    .then_some(strings::NOTE_SESSION_LOG_NAME_INVALID),
            )))
            .collect()
    }

    /// A row in the state the screen gives `id`.
    fn row_for(
        &self,
        id: RowId,
        label: &'static str,
        value: String,
        status: Option<&'static str>,
    ) -> Row {
        Row::new(id, label, value, self.row_state(id), status)
    }

    /// The note of a row an administrator policy locks.
    fn status_for(state: RowState, locked: &'static str) -> Option<&'static str> {
        match state {
            RowState::AdminLocked => Some(locked),
            RowState::Fixed | RowState::Editable | RowState::Disabled => None,
        }
    }

    /// The first rows of the page: theme, window and tooltips.
    fn window_rows(&self) -> Vec<Row> {
        let row = |id, label, value: String, status: Option<&'static str>| {
            self.row_for(id, label, value, status)
        };
        vec![
            row(
                RowId::Theme,
                strings::LABEL_THEME,
                match self.selected_custom_theme() {
                    Some((_, name)) => strings::custom_theme_option(name),
                    None => strings::theme_choice_label(self.effective.theme).to_owned(),
                },
                Self::status_for(self.row_state(RowId::Theme), strings::LOCKED_BY_POLICY),
            ),
            row(
                RowId::WindowMode,
                strings::LABEL_WINDOW_MODE,
                strings::window_mode_label(self.effective.window_mode).to_owned(),
                Self::status_for(self.row_state(RowId::WindowMode), strings::LOCKED_BY_POLICY),
            ),
            row(
                RowId::TitleBar,
                strings::LABEL_TITLE_BAR,
                strings::title_bar_label(self.effective.title_bar).to_owned(),
                None,
            ),
            row(
                RowId::TooltipDelay,
                strings::LABEL_TOOLTIP_DELAY,
                strings::tooltip_delay_label(self.effective.tooltip_delay_ms),
                self.tooltip
                    .invalid
                    .then_some(strings::NOTE_TOOLTIP_DELAY_INVALID),
            ),
            row(
                RowId::ConnectBarChord,
                strings::LABEL_CONNECT_BAR_CHORD,
                strings::connect_bar_chord_label(self.effective.connect_bar_chord).to_owned(),
                None,
            ),
            row(
                RowId::WindowMemory,
                strings::LABEL_WINDOW_MEMORY,
                strings::window_memory_label(self.unremembered_windows()),
                None,
            ),
        ]
    }

    /// The escape sequence rows: what the terminal security gate does with each query.
    fn terminal_policy_rows(&self) -> Vec<Row> {
        let row = |id, label, value: String, status: Option<&'static str>| {
            self.row_for(id, label, value, status)
        };
        let policy = self.escape_policy();
        let osc52_state = self.row_state(RowId::Osc52Write);
        let read = policy.clipboard_read_verdict(&ClipboardRead {
            targets: String::new(),
        });
        let title_report_allowed =
            policy.reply_allowed(&Query::TitleReport(TitleKind::Window), &[]);
        let hyperlink = policy.hyperlink_verdict(&Hyperlink {
            id: None,
            uri: String::new(),
        });
        vec![
            row(
                RowId::Osc52Write,
                strings::LABEL_OSC52_WRITE,
                strings::osc52_policy_label(policy.osc52_write_policy()).to_owned(),
                Self::status_for(osc52_state, strings::ENFORCED_BY_ADMINISTRATOR),
            ),
            row(
                RowId::Osc52Read,
                strings::LABEL_OSC52_READ,
                strings::verdict_label(read).to_owned(),
                Some(strings::NOTE_FIXED),
            ),
            row(
                RowId::TitleReport,
                strings::LABEL_TITLE_REPORT,
                strings::verdict_label(if title_report_allowed {
                    Verdict::Allow
                } else {
                    Verdict::Deny
                })
                .to_owned(),
                Some(strings::NOTE_FIXED),
            ),
            row(
                RowId::TerminalReplies,
                strings::LABEL_TERMINAL_REPLIES,
                if policy.is_strict() {
                    strings::verdict_label(Verdict::Deny).to_owned()
                } else {
                    strings::REPLIES_VALIDATED.to_owned()
                },
                Some(strings::NOTE_FIXED),
            ),
            row(
                RowId::Hyperlinks,
                strings::LABEL_HYPERLINKS,
                strings::verdict_label(hyperlink).to_owned(),
                Some(strings::NOTE_FIXED),
            ),
        ]
    }

    /// The rows for the PKCS#11 module, the local API, scripts, graphics and logging.
    fn script_rows(&self) -> Vec<Row> {
        let row = |id, label, value: String, status: Option<&'static str>| {
            self.row_for(id, label, value, status)
        };
        vec![
            row(
                RowId::Pkcs11Module,
                strings::LABEL_PKCS11_MODULE,
                if self.effective.pkcs11_module_path.is_some() {
                    path_text(self.effective.pkcs11_module_path.as_deref())
                } else {
                    strings::PKCS11_PLACEHOLDER.to_owned()
                },
                self.pkcs11_invalid.or(Self::status_for(
                    self.row_state(RowId::Pkcs11Module),
                    strings::LOCKED_BY_POLICY,
                )),
            ),
            row(
                RowId::LocalApi,
                strings::LABEL_LOCAL_API,
                strings::on_off_label(self.effective.local_api_enabled).to_owned(),
                Self::status_for(self.row_state(RowId::LocalApi), strings::LOCKED_BY_POLICY),
            ),
            row(
                RowId::LocalApiScriptIdentities,
                strings::LABEL_LOCAL_API_SCRIPT_IDENTITIES,
                strings::on_off_label(self.effective.local_api_script_identities).to_owned(),
                None,
            ),
            row(
                RowId::ScriptLibraryDir,
                strings::LABEL_SCRIPT_LIBRARY_DIR,
                if self.effective.script_library_dir.is_some() {
                    path_text(self.effective.script_library_dir.as_deref())
                } else {
                    strings::SCRIPT_LIBRARY_DEFAULT.to_owned()
                },
                None,
            ),
            row(
                RowId::ResultWindow,
                strings::LABEL_RESULT_WINDOW,
                strings::result_window_label(self.effective.script_result_window).to_owned(),
                None,
            ),
            row(
                RowId::BuiltinScripts,
                strings::SCRIPTS_ENABLE_BUILTIN,
                strings::on_off_label(self.effective.enable_builtin_scripts).to_owned(),
                None,
            ),
            row(
                RowId::BuiltinScriptRuns,
                strings::LABEL_BUILTIN_RUNS,
                strings::on_off_label(self.effective.allow_builtin_script_runs).to_owned(),
                None,
            ),
            row(
                RowId::PauseScriptTriggers,
                strings::LABEL_PAUSE_TRIGGERS,
                strings::on_off_label(
                    self.effective.pause_script_triggers || self.effective.forbid_script_triggers,
                )
                .to_owned(),
                Self::status_for(
                    self.row_state(RowId::PauseScriptTriggers),
                    strings::LOCKED_BY_POLICY,
                ),
            ),
            row(
                RowId::GraphicsBackend,
                strings::LABEL_GRAPHICS_BACKEND,
                strings::graphics_backend_label(self.effective.graphics_backend).to_owned(),
                Self::status_for(
                    self.row_state(RowId::GraphicsBackend),
                    strings::LOCKED_BY_POLICY,
                ),
            ),
            row(
                RowId::UseX11,
                strings::LABEL_USE_X11,
                strings::on_off_label(self.effective.use_x11).to_owned(),
                Self::status_for(self.row_state(RowId::UseX11), strings::LOCKED_BY_POLICY),
            ),
            row(
                RowId::LogLevel,
                strings::LABEL_LOG_LEVEL,
                strings::log_level_label(self.effective.log_level).to_owned(),
                Self::status_for(self.row_state(RowId::LogLevel), strings::LOCKED_BY_POLICY),
            ),
        ]
    }

    /// The Network section: the mode, and the custom proxy's fields while the mode is Custom.
    /// A SOCKS proxy adds its version, and SOCKS 4 and 4a drop the credential, which they cannot
    /// send.
    pub(super) fn proxy_rows(&self) -> Vec<Row> {
        let form = &self.proxy;
        let row = |id, label, value: String, field: Option<FieldId>| {
            let state = self.row_state(id);
            let status = match state {
                RowState::AdminLocked => Some(strings::LOCKED_BY_POLICY),
                _ => field.and_then(|field| form.error(field)),
            };
            Row::new(id, label, value, state, status)
        };
        let mut rows = vec![row(
            RowId::ProxyMode,
            strings::LABEL_PROXY_MODE,
            ProxyModeChoice::of(form.is_custom()).label().to_owned(),
            None,
        )];
        if !form.is_custom() {
            return rows;
        }
        let draft = form.draft();
        rows.push(row(
            RowId::ProxyKind,
            strings::LABEL_PROXY_KIND,
            strings::proxy_kind_label(form.kind()).to_owned(),
            None,
        ));
        if form.shows_version() {
            rows.push(row(
                RowId::ProxyVersion,
                strings::LABEL_PROXY_VERSION,
                strings::socks_version_label(form.version()).to_owned(),
                None,
            ));
        }
        rows.push(row(
            RowId::ProxyHost,
            strings::LABEL_PROXY_HOST,
            draft.host.clone(),
            Some(FieldId::ProxyHost),
        ));
        rows.push(row(
            RowId::ProxyPort,
            strings::LABEL_PROXY_PORT,
            draft.port.clone(),
            Some(FieldId::ProxyPort),
        ));
        rows.push(row(
            RowId::ProxyUser,
            strings::LABEL_PROXY_USER,
            draft.username.clone(),
            Some(FieldId::ProxyUser),
        ));
        if form.shows_credential() {
            let current = form.credential();
            let shown = self
                .credential_choices(current)
                .into_iter()
                .find(|choice| choice.value == current)
                .map(|choice| choice.label)
                .unwrap_or_default();
            let mut credential = row(
                RowId::ProxyCredential,
                strings::LABEL_PROXY_CREDENTIAL,
                shown,
                Some(FieldId::ProxyCredential),
            );
            if self.vault_unopened && credential.state == RowState::Editable {
                credential.status = Some(strings::EDITOR_VAULT_UNOPENED);
            }
            rows.push(credential);
        }
        let mut apply = row(
            RowId::ProxyApply,
            strings::LABEL_PROXY_APPLY,
            String::new(),
            None,
        );
        if apply.state == RowState::Editable {
            apply.status = Some(strings::NOTE_PROXY_APPLY);
        }
        rows.push(apply);
        rows
    }

    /// The vault credentials the proxy picker offers, plus `current` when the vault does not
    /// list it.
    pub(super) fn credential_choices(
        &self,
        current: Option<CredentialRef>,
    ) -> Vec<PickerChoice<Option<CredentialRef>>> {
        credential_choices(&self.credentials, current, self.vault_unopened)
    }

    /// The Send to sessions card of the Panels section.
    pub(super) fn send_rows(&self) -> Vec<Row> {
        let row = |id, label, value: String, status: Option<&'static str>| {
            Row::new(id, label, value, self.row_state(id), status)
        };
        vec![
            row(
                RowId::SendLineEnding,
                strings::LABEL_SEND_LINE_ENDING,
                strings::line_ending_label(self.send.ending).to_owned(),
                None,
            ),
            row(
                RowId::SendConfirmThreshold,
                strings::LABEL_SEND_CONFIRM_THRESHOLD,
                self.send.threshold.to_string(),
                self.threshold_invalid
                    .then_some(strings::NOTE_SEND_CONFIRM_THRESHOLD_INVALID),
            ),
            row(
                RowId::ConnectConfirm,
                strings::LABEL_CONNECT_CONFIRM,
                match self.effective.connect_confirm_above {
                    0 => strings::CONNECT_CONFIRM_NEVER.to_owned(),
                    sessions => sessions.to_string(),
                },
                if self.connect_confirm.invalid {
                    Some(strings::NOTE_CONNECT_CONFIRM_INVALID)
                } else if self.row_state(RowId::ConnectConfirm) == RowState::AdminLocked {
                    Some(strings::LOCKED_BY_POLICY)
                } else {
                    None
                },
            ),
        ]
    }

    /// The Panels card of the Panels section.
    pub(super) fn panel_rows(&self) -> Vec<Row> {
        let row = |id, label, value: String| Row::new(id, label, value, self.row_state(id), None);
        let collapse = self.row_state(RowId::CollapseSessionListOnOpen);
        let switch_row = |id, label, on| {
            let state = self.row_state(id);
            Row::new(
                id,
                label,
                strings::on_off_label(on).to_owned(),
                state,
                (state == RowState::AdminLocked).then_some(strings::LOCKED_BY_POLICY),
            )
        };
        vec![
            row(
                RowId::SessionListOpenOn,
                strings::LABEL_SESSION_LIST_OPEN_ON,
                strings::open_on_label(self.session_list_open_on).to_owned(),
            ),
            Row::new(
                RowId::CollapseSessionListOnOpen,
                strings::LABEL_COLLAPSE_SESSION_LIST_ON_OPEN,
                strings::on_off_label(self.effective.collapse_session_list_on_open).to_owned(),
                collapse,
                (collapse == RowState::AdminLocked).then_some(strings::LOCKED_BY_POLICY),
            ),
            row(
                RowId::DrawerOpenOn,
                strings::LABEL_DRAWER_OPEN_ON,
                strings::open_on_label(self.drawer_open_on).to_owned(),
            ),
            row(
                RowId::FolderState,
                strings::LABEL_FOLDER_STATE,
                strings::folder_mode_label(self.folder_mode).to_owned(),
            ),
            switch_row(
                RowId::EditorCollapseSections,
                strings::LABEL_EDITOR_COLLAPSE_SECTIONS,
                self.effective.editor_collapse_sections,
            ),
            switch_row(
                RowId::EditorExpandOnSearch,
                strings::LABEL_EDITOR_EXPAND_ON_SEARCH,
                self.effective.editor_expand_on_search,
            ),
        ]
    }

    /// The Session tab card of the Panels section.
    pub(super) fn tab_rows(&self) -> Vec<Row> {
        let switch_row = |id, label, on| {
            let state = self.row_state(id);
            Row::new(
                id,
                label,
                strings::on_off_label(on).to_owned(),
                state,
                (state == RowState::AdminLocked).then_some(strings::LOCKED_BY_POLICY),
            )
        };
        vec![
            switch_row(
                RowId::CloseTabOnDisconnect,
                strings::LABEL_CLOSE_TAB_ON_DISCONNECT,
                self.effective.close_tab_on_disconnect,
            ),
            switch_row(
                RowId::ConfirmCloseLiveSessions,
                strings::LABEL_CONFIRM_CLOSE_LIVE_SESSIONS,
                self.effective.confirm_close_live_sessions,
            ),
            switch_row(
                RowId::ClearScrollbackOnReconnect,
                strings::LABEL_CLEAR_SCROLLBACK_ON_RECONNECT,
                self.effective.clear_scrollback_on_reconnect,
            ),
        ]
    }

    /// The Session history card of the Panels section.
    pub(super) fn history_rows(&self) -> Vec<Row> {
        vec![
            Row::new(
                RowId::HistoryMax,
                strings::LABEL_HISTORY_MAX,
                strings::history_max_label(self.effective.history_max),
                self.row_state(RowId::HistoryMax),
                self.history_max
                    .invalid
                    .then_some(strings::NOTE_HISTORY_MAX_INVALID),
            ),
            Row::new(
                RowId::HistoryClearOnExit,
                strings::LABEL_HISTORY_CLEAR_ON_EXIT,
                strings::on_off_label(self.effective.history_clear_on_exit).to_owned(),
                self.row_state(RowId::HistoryClearOnExit),
                None,
            ),
        ]
    }

    /// The Downloads card of the Panels section.
    pub(super) fn download_rows(&self) -> Vec<Row> {
        vec![Row::new(
            RowId::MarkDownloads,
            strings::LABEL_MARK_DOWNLOADS,
            strings::on_off_label(self.effective.mark_downloads).to_owned(),
            self.row_state(RowId::MarkDownloads),
            None,
        )]
    }

    /// The Mouse & scrolling card of the Panels section.
    pub(super) fn mouse_rows(&self) -> Vec<Row> {
        let mouse = &self.effective.mouse;
        let number = |field: NumberField, label, value: String| {
            Row::new(
                field.row(),
                label,
                value,
                self.row_state(field.row()),
                self.number_drafts
                    .is_refused(field)
                    .then_some(field.invalid_note()),
            )
        };
        vec![
            Row::new(
                RowId::ZoomResetShortcut,
                strings::LABEL_ZOOM_RESET_SHORTCUT,
                strings::on_off_label(mouse.zoom_reset_shortcut).to_owned(),
                self.row_state(RowId::ZoomResetShortcut),
                None,
            ),
            number(
                NumberField::ZoomMinPx,
                strings::LABEL_ZOOM_MIN,
                strings::px_label(mouse.zoom_min_px),
            ),
            number(
                NumberField::ZoomMaxPx,
                strings::LABEL_ZOOM_MAX,
                strings::px_label(mouse.zoom_max_px),
            ),
            number(
                NumberField::ZoomPercentPerNotch,
                strings::LABEL_ZOOM_PERCENT,
                format!(
                    "{}{}",
                    mouse.zoom_percent_per_notch,
                    strings::ZOOM_PERCENT_UNIT
                ),
            ),
        ]
    }

    /// The Typography card of the Appearance section. The interface rows carry the restart note
    /// until a refused input needs the line.
    pub(super) fn typography_rows(&self) -> Vec<Row> {
        let typography = &self.effective.typography;
        let number = |field: NumberField, label, value: String, note: Option<&'static str>| {
            Row::new(
                field.row(),
                label,
                value,
                self.row_state(field.row()),
                if self.number_drafts.is_refused(field) {
                    Some(field.invalid_note())
                } else {
                    note
                },
            )
        };
        let family = |id, label, family: &str, note| {
            Row::new(
                id,
                label,
                strings::font_family_label(family),
                self.row_state(id),
                note,
            )
        };
        let flag = |id, label, on: bool| {
            Row::new(
                id,
                label,
                strings::on_off_label(on).to_owned(),
                self.row_state(id),
                None,
            )
        };
        vec![
            family(
                RowId::UiFontFamily,
                strings::LABEL_UI_FONT_FAMILY,
                &typography.ui_font_family,
                Some(strings::NOTE_FONT_RESTART),
            ),
            number(
                NumberField::UiFontSize,
                strings::LABEL_UI_FONT_SIZE,
                strings::px_label(typography.ui_font_size),
                Some(strings::NOTE_FONT_RESTART),
            ),
            family(
                RowId::TerminalFontFamily,
                strings::LABEL_TERMINAL_FONT_FAMILY,
                &typography.terminal_font_family,
                None,
            ),
            number(
                NumberField::TerminalFontSize,
                strings::LABEL_TERMINAL_FONT_SIZE,
                strings::px_label(typography.terminal_font_size),
                None,
            ),
            number(
                NumberField::LineHeight,
                strings::LABEL_LINE_HEIGHT,
                strings::line_height_label(typography.terminal_line_height),
                None,
            ),
            number(
                NumberField::LetterSpacing,
                strings::LABEL_LETTER_SPACING,
                strings::px_label(typography.terminal_letter_spacing),
                None,
            ),
            flag(
                RowId::BoldIsBright,
                strings::LABEL_BOLD_IS_BRIGHT,
                typography.bold_is_bright,
            ),
            flag(
                RowId::BoldWeight,
                strings::LABEL_BOLD_WEIGHT,
                typography.bold_uses_bold_weight,
            ),
        ]
    }

    /// The SSH host keys section: the policy's value while the administrator sets one, else the
    /// user's choice.
    pub(super) fn host_key_rows(&self) -> Vec<Row> {
        let user = self.effective.ssh_host_key_user;
        let admin = self.effective.ssh_host_key_admin;
        let row = |id, label, user: Option<bool>, admin: Option<bool>| {
            let state = self.row_state(id);
            Row::new(
                id,
                label,
                strings::host_key_choice_label(admin.or(user)).to_owned(),
                state,
                (state == RowState::AdminLocked).then_some(strings::LOCKED_BY_POLICY),
            )
        };
        vec![
            row(
                RowId::HostKeyTofu,
                strings::LABEL_HOST_KEY_TOFU,
                user.tofu,
                admin.tofu,
            ),
            row(
                RowId::HostKeyStrictKex,
                strings::LABEL_HOST_KEY_STRICT_KEX,
                user.strict_kex_required,
                admin.strict_kex_required,
            ),
            row(
                RowId::HostKeyLegacy,
                strings::LABEL_HOST_KEY_LEGACY,
                user.allow_legacy_hostkey_algos,
                admin.allow_legacy_hostkey_algos,
            ),
        ]
    }

    /// The Updates section. While the administrator turned updates off it is a single line.
    pub(super) fn update_rows(&self) -> Vec<Row> {
        let row = |id, label, value: String, status: Option<&'static str>| {
            Row::new(id, label, value, self.row_state(id), status)
        };
        let locked_status =
            |id| (self.row_state(id) == RowState::AdminLocked).then_some(strings::LOCKED_BY_POLICY);
        let releases = row(
            RowId::UpdateReleases,
            strings::LABEL_UPDATE_RELEASES,
            String::new(),
            None,
        );
        if !self.effective.updates_enabled {
            return vec![
                row(
                    RowId::UpdatesOff,
                    strings::LABEL_UPDATE_STATE,
                    strings::UPDATES_OFF_BY_ADMIN.to_owned(),
                    None,
                ),
                releases,
            ];
        }

        // The mode and its window: locked by policy, or disabled while checks are off.
        let mode_status = |id| match self.row_state(id) {
            RowState::AdminLocked => Some(strings::LOCKED_BY_POLICY),
            RowState::Disabled => Some(strings::UPDATE_BACKGROUND_CHECKS_OFF),
            RowState::Fixed | RowState::Editable => None,
        };
        let mut rows = vec![
            row(
                RowId::UpdateVersion,
                strings::LABEL_UPDATE_VERSION,
                self.updates.version.clone(),
                None,
            ),
            row(
                RowId::UpdateChecks,
                strings::LABEL_UPDATE_CHECKS,
                strings::on_off_label(self.effective.background_checks).to_owned(),
                locked_status(RowId::UpdateChecks),
            ),
            row(
                RowId::UpdateInstallType,
                strings::LABEL_UPDATE_INSTALL_TYPE,
                self.updates.install_text().to_owned(),
                None,
            ),
            row(
                RowId::UpdateMode,
                strings::LABEL_UPDATE_MODE,
                UpdateModeKind::of(&self.effective.update_mode)
                    .label()
                    .to_owned(),
                mode_status(RowId::UpdateMode),
            ),
        ];
        if let UpdateMode::Auto { install_window } = &self.effective.update_mode {
            rows.push(row(
                RowId::UpdateWindowStart,
                strings::LABEL_UPDATE_WINDOW_START,
                ClockChoice::start_of(install_window).to_string(),
                mode_status(RowId::UpdateWindowStart),
            ));
            rows.push(row(
                RowId::UpdateWindowEnd,
                strings::LABEL_UPDATE_WINDOW_END,
                ClockChoice::end_of(install_window).to_string(),
                mode_status(RowId::UpdateWindowEnd),
            ));
            let last_day = install_window.days.iter().count() == 1;
            rows.push(row(
                RowId::UpdateWindowDays,
                strings::LABEL_UPDATE_WINDOW_DAYS,
                strings::weekdays_text(install_window.days),
                mode_status(RowId::UpdateWindowDays)
                    .or(last_day.then_some(strings::NOTE_UPDATE_WINDOW_LAST_DAY)),
            ));
        }
        rows.push(row(
            RowId::UpdateInterval,
            strings::LABEL_UPDATE_INTERVAL,
            strings::update_interval_text(self.effective.update_check_interval_hours),
            locked_status(RowId::UpdateInterval),
        ));
        rows.push(row(
            RowId::UpdateLastCheck,
            strings::LABEL_UPDATE_LAST_CHECK,
            self.updates.last_check_text(),
            None,
        ));
        rows.push(row(
            RowId::UpdateCheckNow,
            strings::LABEL_UPDATE_CHECK_NOW,
            String::new(),
            self.updates.check_now_status(),
        ));
        if let Some(version) = &self.updates.available {
            rows.push(row(
                RowId::UpdateNow,
                strings::LABEL_UPDATE_NOW,
                version.to_string(),
                None,
            ));
        }
        rows.push(releases);
        rows
    }
}
