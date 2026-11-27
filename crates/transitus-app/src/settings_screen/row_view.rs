//! The control and layout of one settings row.

use iced::widget::column;

use super::*;

impl SettingsModel {
    /// The control of a number row: the field, its unit and Apply.
    pub(super) fn number_view<'a>(&'a self, field: NumberField) -> Element<'a, Message> {
        let mut line = row![
            style::text_field(field.placeholder(), self.number_drafts.text(field))
                .on_input(move |draft| Message::NumberEdited(field, draft))
                .on_submit(Message::NumberSubmitted(field))
                .width(Length::Fixed(100.0)),
        ]
        .spacing(8)
        .align_y(iced::Alignment::Center);
        if let Some(unit) = field.unit() {
            line = line.push(text(unit));
        }
        line.push(
            ButtonKind::Secondary
                .button(strings::BUTTON_APPLY)
                .on_press(Message::NumberSubmitted(field)),
        )
        .into()
    }

    pub(super) fn row_view<'a>(&'a self, row: &Row) -> Element<'a, Message> {
        let editable = row.state == RowState::Editable;
        let control = self
            .window_control(row, editable)
            .or_else(|| self.script_control(row, editable))
            .or_else(|| self.update_control(row, editable))
            .or_else(|| self.typography_control(row, editable))
            .or_else(|| self.network_control(row, editable))
            .unwrap_or_else(|| text(row.value.clone()).into());

        let mut cell = if row.id == RowId::WindowMemory {
            // Three switches do not fit beside the label, so the block sits under it.
            column![label_view(row), control].spacing(style::SPACE_SM)
        } else {
            let mut line = row![label_view(row), control].spacing(12);
            if row.state == RowState::AdminLocked {
                line = line.push(text(strings::LOCKED_BADGE).style(text::warning));
            }
            column![line].spacing(2)
        };
        if let Some(status) = row.status {
            cell = cell.push(text(status).size(12).style(secondary_text));
        }
        container(cell).id(row.id.widget_id()).into()
    }

    /// The Enable all and Disable all buttons above one remember-window switch per window kind,
    /// ordered by label and wrapped at most three to a line.
    fn window_memory_view<'a>(&'a self) -> Element<'a, Message> {
        let bulk = |label: &'static str, remembered: bool| {
            ButtonKind::Secondary.button(label).on_press_maybe(
                self.window_memory_all_changes(remembered)
                    .then_some(Message::WindowMemoryAll(remembered)),
            )
        };
        let buttons = row![
            bulk(strings::BUTTON_WINDOWS_ENABLE_ALL, true),
            bulk(strings::BUTTON_WINDOWS_DISABLE_ALL, false),
        ]
        .spacing(style::SPACE_SM);
        let boxes = ChildKind::sorted_by_label().map(|kind| {
            let remembered = !self
                .effective
                .windows_not_remembered
                .contains(kind.key().name());
            Element::from(
                key_check(remembered)
                    .label(kind.label())
                    .width(WINDOW_MEMORY_ITEM_WIDTH)
                    .on_toggle(move |on| Message::WindowMemoryToggled(kind, on)),
            )
        });
        let grid = iced::widget::Row::with_children(boxes)
            .spacing(style::SPACE_MD)
            .width(WINDOW_MEMORY_BLOCK_WIDTH)
            .wrap()
            .vertical_spacing(style::SPACE_SM);
        column![buttons, grid].spacing(style::SPACE_SM).into()
    }

    /// The control of a theme, window or tooltip row.
    fn window_control<'a>(&'a self, row: &Row, editable: bool) -> Option<Element<'a, Message>> {
        let control: Element<'a, Message> = match (row.id, editable) {
            (RowId::Theme, true) => key_select(
                self.theme_options(),
                Some(self.selected_theme_option()),
                |option| match option {
                    ThemeOption::Builtin(choice) => Message::ThemeSelected(choice),
                    ThemeOption::Custom { id, .. } => Message::CustomThemeSelected(id),
                },
            )
            .into(),
            (RowId::WindowMode, true) => enum_select(
                [WindowMode::Central, WindowMode::SessionList],
                self.effective.window_mode,
                strings::window_mode_label,
                Message::WindowModeSelected,
            ),
            (RowId::TitleBar, true) => enum_select(
                [TitleBarStyle::Custom, TitleBarStyle::Native],
                self.effective.title_bar,
                strings::title_bar_label,
                Message::TitleBarSelected,
            ),
            (RowId::ConnectBarChord, true) => enum_select(
                [
                    ConnectBarChord::AltR,
                    ConnectBarChord::CtrlShift,
                    ConnectBarChord::Off,
                ],
                self.effective.connect_bar_chord,
                strings::connect_bar_chord_label,
                Message::ConnectBarChordSelected,
            ),
            (RowId::WindowMemory, true) => self.window_memory_view(),
            (RowId::TooltipDelay, true) => self.tooltip.view(
                strings::TOOLTIP_DELAY_PLACEHOLDER,
                strings::TOOLTIP_DELAY_UNIT,
                Message::TooltipDelayEdited,
                Message::TooltipDelaySubmitted,
            ),
            _ => return None,
        };
        Some(control)
    }

    /// The control of a terminal security, script, local API or graphics row.
    fn script_control<'a>(&'a self, row: &Row, editable: bool) -> Option<Element<'a, Message>> {
        let control: Element<'a, Message> = match (row.id, editable) {
            (RowId::Osc52Write, true) => enum_select(
                [Osc52Policy::Allow, Osc52Policy::Prompt, Osc52Policy::Deny],
                self.effective.osc52_policy,
                strings::osc52_policy_label,
                Message::Osc52Selected,
            ),
            (RowId::Pkcs11Module, true) => row![
                style::text_field(strings::PKCS11_PLACEHOLDER, &self.pkcs11_draft)
                    .on_input(Message::Pkcs11Edited)
                    .on_submit(Message::Pkcs11Submitted)
                    .width(Length::Fill),
                ButtonKind::Secondary
                    .button(strings::BUTTON_APPLY)
                    .on_press(Message::Pkcs11Submitted),
            ]
            .spacing(8)
            .into(),
            (RowId::ScriptLibraryDir, true) => row![
                style::text_field(strings::SCRIPT_LIBRARY_DEFAULT, &self.script_library_draft)
                    .on_input(Message::ScriptLibraryEdited)
                    .on_submit(Message::ScriptLibrarySubmitted)
                    .width(Length::Fill),
                ButtonKind::Secondary
                    .button(strings::BUTTON_BROWSE)
                    .on_press(Message::ScriptLibraryBrowse),
                ButtonKind::Secondary
                    .button(strings::BUTTON_APPLY)
                    .on_press(Message::ScriptLibrarySubmitted),
            ]
            .spacing(8)
            .into(),
            (RowId::ResultWindow, true) => enum_select(
                [
                    ResultWindowSetting::ScriptDefault,
                    ResultWindowSetting::Always,
                    ResultWindowSetting::Never,
                ],
                self.effective.script_result_window,
                strings::result_window_label,
                Message::ResultWindowSelected,
            ),
            (RowId::BuiltinScripts, true) => key_check(self.effective.enable_builtin_scripts)
                .label(strings::SCRIPTS_ENABLE_BUILTIN)
                .on_toggle(Message::BuiltinScriptsToggled)
                .into(),
            (RowId::GraphicsBackend, true) => enum_select(
                GRAPHICS_BACKENDS,
                self.effective.graphics_backend,
                strings::graphics_backend_label,
                Message::GraphicsBackendSelected,
            ),
            (RowId::LogLevel, true) => enum_select(
                LOG_LEVELS,
                self.effective.log_level,
                strings::log_level_label,
                Message::LogLevelSelected,
            ),
            (RowId::BuiltinScriptRuns, true) => key_check(self.effective.allow_builtin_script_runs)
                .label(strings::SCRIPTS_ALLOW_BUILTIN_RUNS)
                .on_toggle(Message::BuiltinScriptRunsToggled)
                .into(),
            (RowId::PauseScriptTriggers, true) => key_check(self.effective.pause_script_triggers)
                .label(strings::SCRIPTS_PAUSE_TRIGGERS)
                .on_toggle(Message::PauseScriptTriggersToggled)
                .into(),
            (RowId::LocalApi, true) => key_check(self.effective.local_api_enabled)
                .label(strings::LOCAL_API_ENABLE)
                .on_toggle(Message::LocalApiToggled)
                .into(),
            (RowId::LocalApiScriptIdentities, true) => {
                key_check(self.effective.local_api_script_identities)
                    .label(strings::LOCAL_API_SCRIPT_IDENTITIES_ENABLE)
                    .on_toggle(Message::LocalApiScriptIdentitiesToggled)
                    .into()
            }
            _ => return None,
        };
        Some(control)
    }

    /// The control of an update, vault lock or tab row.
    fn update_control<'a>(&'a self, row: &Row, editable: bool) -> Option<Element<'a, Message>> {
        let control: Element<'a, Message> = match (row.id, editable) {
            (RowId::UpdateChecks, true) => key_check(self.effective.background_checks)
                .label(strings::UPDATE_CHECKS_ENABLE)
                .on_toggle(Message::UpdateChecksToggled)
                .into(),
            (RowId::UpdateMode, true) => enum_select(
                UpdateModeKind::ALL,
                UpdateModeKind::of(&self.effective.update_mode),
                UpdateModeKind::label,
                Message::UpdateModeSelected,
            ),
            (RowId::UpdateWindowStart | RowId::UpdateWindowEnd, true) => {
                let UpdateMode::Auto { install_window } = &self.effective.update_mode else {
                    return None;
                };
                if row.id == RowId::UpdateWindowStart {
                    let current = ClockChoice::start_of(install_window);
                    key_select(
                        ClockChoice::options_with(current),
                        Some(current),
                        Message::UpdateWindowStartSelected,
                    )
                    .into()
                } else {
                    let current = ClockChoice::end_of(install_window);
                    key_select(
                        ClockChoice::options_with(current),
                        Some(current),
                        Message::UpdateWindowEndSelected,
                    )
                    .into()
                }
            }
            (RowId::UpdateWindowDays, true) => {
                let UpdateMode::Auto { install_window } = &self.effective.update_mode else {
                    return None;
                };
                let boxes = Weekday::ALL.map(|day| {
                    Element::from(
                        key_check(install_window.days.contains(day))
                            .label(strings::weekday_short(day))
                            .on_toggle(move |_| Message::UpdateWindowDayToggled(day)),
                    )
                });
                iced::widget::Row::with_children(boxes).spacing(12).into()
            }
            (RowId::UpdateCheckNow, _) => ButtonKind::Secondary
                .button(strings::BUTTON_UPDATE_CHECK_NOW)
                .on_press_maybe(editable.then_some(Message::CheckForUpdates))
                .into(),
            (RowId::UpdateNow, _) => row![
                text(row.value.clone()),
                ButtonKind::Primary
                    .button(strings::BUTTON_UPDATE_NOW)
                    .on_press_maybe(editable.then_some(Message::UpdateNow))
            ]
            .spacing(style::SPACE_MD)
            .align_y(iced::Alignment::Center)
            .into(),
            (RowId::UpdateReleases, _) => ButtonKind::Secondary
                .button(strings::BUTTON_UPDATE_RELEASES)
                .on_press(Message::OpenLink(ProjectLink::Releases))
                .into(),
            (RowId::VaultIdleLock, true) => {
                let current = IdleLockChoice(self.effective.vault_idle_lock_minutes);
                key_select(
                    IdleLockChoice::options_with(current),
                    Some(current),
                    Message::VaultIdleLockSelected,
                )
                .into()
            }
            (RowId::VaultScreenLock, true) => key_check(self.effective.lock_vault_on_screen_lock)
                .label(strings::VAULT_SCREEN_LOCK_ENABLE)
                .on_toggle(Message::VaultScreenLockToggled)
                .into(),
            (RowId::CloseTabOnDisconnect, true) => {
                key_check(self.effective.close_tab_on_disconnect)
                    .label(strings::CLOSE_TAB_ON_DISCONNECT_ENABLE)
                    .on_toggle(Message::CloseTabOnDisconnectToggled)
                    .into()
            }
            _ => return None,
        };
        Some(control)
    }

    /// The control of a history, download, typography, panel or send row.
    fn typography_control<'a>(&'a self, row: &Row, editable: bool) -> Option<Element<'a, Message>> {
        let control: Element<'a, Message> = match (row.id, editable) {
            (RowId::HistoryMax, true) => self.history_max.view(
                strings::HISTORY_MAX_PLACEHOLDER,
                strings::HISTORY_MAX_UNIT,
                Message::HistoryMaxEdited,
                Message::HistoryMaxSubmitted,
            ),
            (RowId::HistoryClearOnExit, true) => key_check(self.effective.history_clear_on_exit)
                .label(strings::HISTORY_CLEAR_ON_EXIT_ENABLE)
                .on_toggle(Message::HistoryClearOnExitToggled)
                .into(),
            (RowId::MarkDownloads, true) => key_check(self.effective.mark_downloads)
                .label(strings::MARK_DOWNLOADS_ENABLE)
                .on_toggle(Message::MarkDownloadsToggled)
                .into(),
            (RowId::UiFontFamily, true) => key_select(
                FontFamilies::choices(
                    &self.font_families.interface,
                    &self.effective.typography.ui_font_family,
                ),
                Some(PickerChoice {
                    value: self.effective.typography.ui_font_family.clone(),
                    label: strings::font_family_label(&self.effective.typography.ui_font_family),
                }),
                |choice| Message::UiFontFamilySelected(choice.value),
            )
            .into(),
            (RowId::TerminalFontFamily, true) => key_select(
                FontFamilies::choices(
                    &self.font_families.terminal,
                    &self.effective.typography.terminal_font_family,
                ),
                Some(PickerChoice {
                    value: self.effective.typography.terminal_font_family.clone(),
                    label: strings::font_family_label(
                        &self.effective.typography.terminal_font_family,
                    ),
                }),
                |choice| Message::TerminalFontFamilySelected(choice.value),
            )
            .into(),
            (RowId::UiFontSize, true) => self.number_view(NumberField::UiFontSize),
            (RowId::TerminalFontSize, true) => self.number_view(NumberField::TerminalFontSize),
            (RowId::LineHeight, true) => self.number_view(NumberField::LineHeight),
            (RowId::LetterSpacing, true) => self.number_view(NumberField::LetterSpacing),
            (RowId::ZoomMinPx, true) => self.number_view(NumberField::ZoomMinPx),
            (RowId::ZoomMaxPx, true) => self.number_view(NumberField::ZoomMaxPx),
            (RowId::ZoomPercentPerNotch, true) => {
                self.number_view(NumberField::ZoomPercentPerNotch)
            }
            (RowId::BoldIsBright, true) => key_check(self.effective.typography.bold_is_bright)
                .label(strings::BOLD_IS_BRIGHT_ENABLE)
                .on_toggle(Message::BoldIsBrightToggled)
                .into(),
            (RowId::BoldWeight, true) => key_check(self.effective.typography.bold_uses_bold_weight)
                .label(strings::BOLD_WEIGHT_ENABLE)
                .on_toggle(Message::BoldWeightToggled)
                .into(),
            (RowId::ZoomResetShortcut, true) => key_check(self.effective.mouse.zoom_reset_shortcut)
                .label(strings::ZOOM_RESET_SHORTCUT_ENABLE)
                .on_toggle(Message::ZoomResetShortcutToggled)
                .into(),
            (RowId::SessionListOpenOn, true) => open_on_select(
                self.session_list_open_on,
                Message::SessionListOpenOnSelected,
            ),
            (RowId::DrawerOpenOn, true) => {
                open_on_select(self.drawer_open_on, Message::DrawerOpenOnSelected)
            }
            (RowId::FolderState, true) => folder_mode_select(self.folder_mode),
            (RowId::SendLineEnding, true) => enum_select(
                LineEnding::ALL,
                self.send.ending,
                strings::line_ending_label,
                Message::SendLineEndingSelected,
            ),
            (RowId::SendConfirmThreshold, true) => row![
                style::text_field(strings::SEND_THRESHOLD_PLACEHOLDER, &self.threshold_draft)
                    .on_input(Message::SendThresholdEdited)
                    .on_submit(Message::SendThresholdSubmitted)
                    .width(Length::Fixed(100.0)),
                ButtonKind::Secondary
                    .button(strings::BUTTON_APPLY)
                    .on_press(Message::SendThresholdSubmitted),
            ]
            .spacing(8)
            .into(),
            _ => return None,
        };
        Some(control)
    }

    /// The control of a limit, session log, host key or proxy row.
    fn network_control<'a>(&'a self, row: &Row, editable: bool) -> Option<Element<'a, Message>> {
        let control: Element<'a, Message> = match (row.id, editable) {
            (RowId::KeepaliveMissLimit, true) => self.keepalive.view(
                strings::KEEPALIVE_MISS_LIMIT_PLACEHOLDER,
                strings::KEEPALIVE_MISS_LIMIT_UNIT,
                Message::KeepaliveMissLimitEdited,
                Message::KeepaliveMissLimitSubmitted,
            ),
            (RowId::ConnectConfirm, true) => self.connect_confirm.view(
                strings::CONNECT_CONFIRM_PLACEHOLDER,
                strings::CONNECT_CONFIRM_UNIT,
                Message::ConnectConfirmEdited,
                Message::ConnectConfirmSubmitted,
            ),
            (RowId::SessionLogRetention, true) => self.retention.view(
                strings::SESSION_LOG_RETENTION_PLACEHOLDER,
                strings::SESSION_LOG_RETENTION_UNIT,
                Message::SessionLogRetentionEdited,
                Message::SessionLogRetentionSubmitted,
            ),
            (RowId::SessionLogNameFormat, true) => {
                let line = row![
                    style::text_field(DEFAULT_FILENAME_TEMPLATE, &self.name_format_draft)
                        .on_input(Message::SessionLogNameFormatEdited)
                        .on_submit(Message::SessionLogNameFormatSubmitted)
                        .width(Length::Fixed(280.0)),
                    ButtonKind::Secondary
                        .button(strings::BUTTON_APPLY)
                        .on_press(Message::SessionLogNameFormatSubmitted),
                    with_reason(
                        ButtonKind::Secondary
                            .button(strings::BUTTON_OPTIONS)
                            .on_press(Message::OpenLogFormatHelp),
                        Some(strings::LOG_FORMAT_HELP_TIP),
                        Position::Top,
                    ),
                ]
                .spacing(8)
                .align_y(iced::Alignment::Center);
                // Why the last format was refused, under the field.
                match &self.name_format_error {
                    Some(error) => column![
                        line,
                        text(error.clone()).size(style::TEXT_SM).style(text::danger)
                    ]
                    .spacing(2)
                    .into(),
                    None => line.into(),
                }
            }
            (RowId::HostKeyTofu, true) => host_key_select(
                self.effective.ssh_host_key_user.tofu,
                Message::HostKeyTofuSelected,
            ),
            (RowId::HostKeyStrictKex, true) => host_key_select(
                self.effective.ssh_host_key_user.strict_kex_required,
                Message::HostKeyStrictKexSelected,
            ),
            (RowId::HostKeyLegacy, true) => host_key_select(
                self.effective.ssh_host_key_user.allow_legacy_hostkey_algos,
                Message::HostKeyLegacySelected,
            ),
            (RowId::ProxyMode, true) => enum_select(
                ProxyModeChoice::ALL,
                ProxyModeChoice::of(self.proxy.is_custom()),
                ProxyModeChoice::label,
                Message::ProxyModeSelected,
            ),
            (RowId::ProxyKind, true) => enum_select(
                [ProxyKind::Http, ProxyKind::Socks],
                self.proxy.kind(),
                strings::proxy_kind_label,
                Message::ProxyKindSelected,
            ),
            (RowId::ProxyVersion, true) => enum_select(
                [SocksVersion::V5, SocksVersion::V4a, SocksVersion::V4],
                self.proxy.version(),
                strings::socks_version_label,
                Message::ProxyVersionSelected,
            ),
            (RowId::ProxyHost, true) => {
                style::text_field(strings::EDITOR_PLACEHOLDER_HOST, &self.proxy.draft().host)
                    .on_input(Message::ProxyHostEdited)
                    .on_submit(Message::ProxyApplied)
                    .into()
            }
            (RowId::ProxyPort, true) => {
                style::text_field(strings::EDITOR_PLACEHOLDER_PORT, &self.proxy.draft().port)
                    .on_input(Message::ProxyPortEdited)
                    .on_submit(Message::ProxyApplied)
                    .width(Length::Fixed(100.0))
                    .into()
            }
            (RowId::ProxyUser, true) => style::text_field(
                strings::EDITOR_PLACEHOLDER_PROXY_USER,
                &self.proxy.draft().username,
            )
            .on_input(Message::ProxyUserEdited)
            .on_submit(Message::ProxyApplied)
            .into(),
            (RowId::ProxyCredential, true) => {
                let current = self.proxy.credential();
                let options = self.credential_choices(current);
                let selected = options.iter().find(|c| c.value == current).cloned();
                key_select(options, selected, |c| {
                    Message::ProxyCredentialSelected(c.value)
                })
                .into()
            }
            (RowId::ProxyApply, _) => ButtonKind::Secondary
                .button(strings::BUTTON_APPLY)
                .on_press_maybe(editable.then_some(Message::ProxyApplied))
                .into(),
            _ => return None,
        };
        Some(control)
    }
}

/// Width of one remember-window switch, sized for the longest window label.
const WINDOW_MEMORY_ITEM_WIDTH: f32 = 200.0;

/// Three switches and the two gaps between them; the block never shows more per line.
const WINDOW_MEMORY_BLOCK_WIDTH: f32 = 3.0 * WINDOW_MEMORY_ITEM_WIDTH + 2.0 * style::SPACE_MD;

/// Width of the label column of a settings row.
pub(super) const LABEL_WIDTH: f32 = 260.0;

/// The label of `row`, followed by the info icon whose tip is the row's description. The icon
/// is a keyboard-focusable button, so the description is reachable without a pointer.
pub(super) fn label_view<'a>(row: &Row) -> Element<'a, Message> {
    let mut label = row![text(row.label)]
        .spacing(style::SPACE_XS)
        .align_y(iced::Alignment::Center);
    if let Some(description) = row.description {
        label = label.push(
            named_icon(Icon::Info, description, Some(Message::DescriptionPressed))
                .size(style::TEXT_SM)
                .padding(2),
        );
    }
    label.width(LABEL_WIDTH).into()
}
/// The Default / Yes / No list of a host key row, showing the user's own choice.
pub(super) fn host_key_select<'a>(
    current: Option<bool>,
    on_select: fn(HostKeyChoice) -> Message,
) -> Element<'a, Message> {
    key_select(HostKeyChoice::ALL, Some(HostKeyChoice(current)), on_select).into()
}

/// The Hover / Click list of a panel opening row.
pub(super) fn open_on_select<'a>(
    current: OpenOn,
    on_select: fn(OpenOn) -> Message,
) -> Element<'a, Message> {
    enum_select(
        [OpenOn::Hover, OpenOn::Click],
        current,
        strings::open_on_label,
        on_select,
    )
}

pub(super) fn folder_mode_select<'a>(current: FolderMode) -> Element<'a, Message> {
    enum_select(
        [
            FolderMode::Remember,
            FolderMode::Expanded,
            FolderMode::Collapsed,
        ],
        current,
        strings::folder_mode_label,
        Message::FolderModeSelected,
    )
}

/// A drop-down of `all` showing `current`, each value labelled by `label`.
pub(super) fn enum_select<'a, T: Copy + PartialEq + 'a>(
    all: impl IntoIterator<Item = T>,
    current: T,
    label: fn(T) -> &'static str,
    on_select: impl Fn(T) -> Message + 'a,
) -> Element<'a, Message> {
    let choice = |value| Choice {
        value,
        label: label(value),
    };
    let options: Vec<Choice<T>> = all.into_iter().map(choice).collect();
    key_select(options, Some(choice(current)), move |c| on_select(c.value)).into()
}
