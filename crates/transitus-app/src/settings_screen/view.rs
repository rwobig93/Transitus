//! The settings screen layout: the section list, the cards and the folder and about cards.

use iced::widget::column;

use super::*;

impl SettingsModel {
    pub fn view<'a>(&'a self, themes: &'a ThemeCatalog) -> Element<'a, Message> {
        let mut errors = column![].spacing(style::SPACE_SM);
        if let Some(reason) = &self.load_error {
            errors = errors.push(text(strings::settings_load_failed(reason)).style(text::danger));
        }
        if let Some(reason) = &self.save_error {
            errors = errors.push(text(strings::settings_save_failed(reason)).style(text::danger));
        }
        if let Some(reason) = &self.open_error {
            errors = errors.push(text(strings::folder_open_failed(reason)).style(text::danger));
        }
        if let Some(reason) = &self.link_error {
            errors = errors.push(text(strings::link_open_failed(reason)).style(text::danger));
        }
        let mut right = column![].width(Length::Fill);
        if self.load_error.is_some()
            || self.save_error.is_some()
            || self.open_error.is_some()
            || self.link_error.is_some()
        {
            right = right.push(container(errors).padding(Padding {
                bottom: 0.0,
                ..Padding::new(16.0)
            }));
        }
        let mut cards: Vec<Element<'a, Message>> = self
            .card(self.selected)
            .into_iter()
            .chain(self.more_cards(self.selected, themes))
            .map(SectionCard::into_element)
            .collect();
        if self.sections().is_empty() {
            cards.push(
                text(strings::SETTINGS_NO_MATCH)
                    .style(secondary_text)
                    .into(),
            );
        }
        right = right.push(
            style::scroll_form(
                container(column(cards).spacing(style::SPACE_MD))
                    .padding(16)
                    .width(Length::Fill),
            )
            .id(SCROLL_ID)
            .height(Length::Fill),
        );
        let divider = container(space::vertical())
            .width(style::BORDER)
            .height(Length::Fill)
            .style(style::card_divider);
        let page = row![self.section_list(), divider, right].into();
        match self.theme_delete_question() {
            Some(question) => popup::over(page, question),
            None => page,
        }
    }

    /// The sections the list offers, in order: the policy problems and the settings problems
    /// only while there are any, and while a search is typed only the sections it matches.
    pub fn sections(&self) -> Vec<SettingsSection> {
        SettingsSection::ALL
            .iter()
            .copied()
            .filter(|section| self.is_shown(*section) && self.section_matches(*section))
            .collect()
    }

    /// Whether the search text lets any of the section's content through; always true without
    /// a search.
    pub(super) fn section_matches(&self, section: SettingsSection) -> bool {
        if !self.filter.is_active() {
            return true;
        }
        match section {
            SettingsSection::PolicyIssues => self.policy_issues().any(|i| self.issue_matches(i)),
            SettingsSection::SettingsIssues => {
                self.settings_issues().any(|i| self.issue_matches(i))
            }
            _ => {
                let rows = self.rows();
                section
                    .scopes()
                    .iter()
                    .any(|scope| self.scope_matches(scope, &rows))
            }
        }
    }

    pub(super) fn issue_matches(&self, issue: &PolicyIssue) -> bool {
        self.filter.admits_any(&[&strings::policy_issue(issue)])
    }

    pub(super) fn row_matches(&self, row: &Row) -> bool {
        self.filter
            .admits(row.label, row.description.unwrap_or_default(), &row.value)
    }

    /// Whether the search lets the card through: one of its rows matches or its keywords do.
    pub(super) fn scope_matches(&self, scope: &CardScope, rows: &[Row]) -> bool {
        self.keywords_match(scope)
            || rows
                .iter()
                .any(|row| scope.rows.contains(&row.id) && self.row_matches(row))
    }

    /// Whether the keywords of the card match the search, which shows the whole card.
    pub(super) fn keywords_match(&self, scope: &CardScope) -> bool {
        !self.filter.is_active() || self.filter.admits_any(&[scope.keywords])
    }

    /// The rows of the card the search lets through, in display order.
    pub(super) fn scope_rows(&self, scope: &CardScope) -> Vec<Row> {
        let whole = self.keywords_match(scope);
        self.rows()
            .into_iter()
            .filter(|row| scope.rows.contains(&row.id) && (whole || self.row_matches(row)))
            .collect()
    }

    /// After the search text changed, moves the selection to the first listed section when the
    /// selected one dropped out.
    pub(super) fn keep_selection_listed(&mut self) {
        let listed = self.sections();
        if !listed.contains(&self.selected)
            && let Some(first) = listed.first()
        {
            self.selected = *first;
        }
    }

    /// Moves the keyboard focus to the search box.
    pub fn focus_search<M: Send + 'static>(&self) -> Task<M> {
        iced::widget::operation::focus(SEARCH_ID)
    }

    pub(super) fn is_shown(&self, section: SettingsSection) -> bool {
        match section {
            SettingsSection::PolicyIssues => self.policy_issues().next().is_some(),
            SettingsSection::SettingsIssues => self.settings_issues().next().is_some(),
            _ => true,
        }
    }

    /// The values an administrator policy supplied that were not used.
    pub(super) fn policy_issues(&self) -> impl Iterator<Item = &PolicyIssue> {
        self.policy_issues
            .iter()
            .filter(|issue| !issue.is_user_setting())
    }

    /// The values of the user's own settings file that were not used.
    pub(super) fn settings_issues(&self) -> impl Iterator<Item = &PolicyIssue> {
        self.policy_issues
            .iter()
            .filter(|issue| issue.is_user_setting())
    }

    /// Selects the entry before or after the selected one; the ends do not wrap.
    pub(super) fn step_section(&mut self, key: ArrowKey) {
        let shown = self.sections();
        if shown.is_empty() {
            return;
        }
        let at = shown.iter().position(|s| *s == self.selected).unwrap_or(0);
        let next = match key {
            ArrowKey::Up => at.saturating_sub(1),
            ArrowKey::Down => (at + 1).min(shown.len() - 1),
        };
        self.selected = shown[next];
    }

    /// The list of sections on the left. Up and Down move the selection while an entry has
    /// the keyboard.
    pub(super) fn section_list(&self) -> Element<'_, Message> {
        let entries = self.sections().into_iter().map(|section| {
            let selected = section == self.selected;
            let title = text(section.title());
            let label: Element<'_, Message> = if matches!(
                section,
                SettingsSection::PolicyIssues | SettingsSection::SettingsIssues
            ) {
                let warning =
                    Icon::TriangleAlert
                        .view(DEFAULT_TEXT_SIZE)
                        .style(|theme: &iced::Theme| text::Style {
                            color: Some(Derived::nav_warning(theme)),
                        });
                row![warning, title]
                    .spacing(style::SPACE_SM)
                    .align_y(iced::Alignment::Center)
                    .into()
            } else {
                title.into()
            };
            key_button(marked(label, selected, DEFAULT_TEXT_SIZE))
                .id(section.id())
                .width(Length::Fill)
                .padding(TAB_PADDING)
                .style(move |theme, status| style::nav_item(theme, status, selected))
                .on_press(Message::SectionSelected(section))
                .into()
        });
        let list = style::scroll_form(column(entries).spacing(TAB_GAP).padding(style::SPACE_SM));
        let search = key_hook(
            search_bar(
                strings::SETTINGS_SEARCH_PLACEHOLDER,
                self.filter.query(),
                SEARCH_ID,
                strings::SETTINGS_SEARCH_CLEAR,
                Message::SearchChanged,
                Message::SearchCleared,
            ),
            Message::SearchStepped,
        )
        .on_escape(|| Message::SearchCleared);
        container(column![
            container(search).padding(style::SPACE_SM),
            key_hook(list, Message::SectionStepped)
        ])
        .width(SECTION_LIST_WIDTH)
        .into()
    }

    /// The question the Delete button of a custom theme asks, "Cancel" being the safe answer.
    pub(super) fn theme_delete_question(&self) -> Option<Popup<'_, Message>> {
        let prompt = match self.pending_theme_delete.as_ref()? {
            PendingThemeDelete::Theme(id) => {
                let name = self
                    .custom_themes
                    .iter()
                    .find(|(custom, _)| custom == id)
                    .map_or(id.as_str(), |(_, name)| name.as_str());
                strings::theme_delete_prompt(name)
            }
            PendingThemeDelete::File(path) => strings::theme_delete_file_prompt(
                &path
                    .file_name()
                    .unwrap_or(path.as_os_str())
                    .to_string_lossy(),
            ),
        };
        Some(Popup::confirm(
            THEME_DELETE_POPUP,
            strings::THEME_DELETE_TITLE,
            prompt,
            strings::BUTTON_THEME_DELETE,
            Message::DeleteThemeConfirmed,
            Message::DeleteThemeCancelled,
        ))
    }

    /// One custom theme of the Custom themes card: its name and the Use, Edit and Delete
    /// buttons. Use says why it is unavailable when the administrator locks the theme or the
    /// theme is already in use.
    pub(super) fn custom_theme_row<'a>(&'a self, theme: &'a AppTheme) -> Element<'a, Message> {
        let in_use = self.effective.custom_theme.as_deref() == Some(theme.id.as_str());
        let locked = !self.is_editable(RowId::Theme);
        let reason = if locked {
            Some(strings::LOCKED_BY_POLICY)
        } else if in_use {
            Some(strings::THEME_ALREADY_IN_USE)
        } else {
            None
        };
        let mut name = column![text(&theme.name)];
        if in_use {
            name = name.push(
                text(strings::THEME_IN_USE)
                    .size(style::TEXT_SM)
                    .style(secondary_text),
            );
        }
        let use_button = ButtonKind::Secondary
            .button(strings::BUTTON_THEME_USE)
            .on_press_maybe(
                reason
                    .is_none()
                    .then(|| Message::CustomThemeSelected(theme.id.clone())),
            );
        row![
            container(name).width(Length::Fill),
            with_reason(use_button, reason, Position::Top),
            ButtonKind::Secondary
                .button(strings::BUTTON_THEME_EDIT)
                .on_press(Message::EditCustomTheme(theme.id.clone())),
            ButtonKind::Danger
                .button(strings::BUTTON_THEME_DELETE)
                .on_press(Message::DeleteCustomTheme(theme.id.clone())),
        ]
        .spacing(style::SPACE_SM)
        .align_y(iced::Alignment::Center)
        .into()
    }

    /// The card of one section, or `None` for a section that has nothing to show now (the policy
    /// problems while there are none, a page the search does not match). A new
    /// [`SettingsSection`] adds its arm here and its cards to [`SettingsSection::scopes`].
    pub(super) fn card<'a>(&'a self, section: SettingsSection) -> Option<SectionCard<'a, Message>> {
        if !self.is_shown(section) || !self.section_matches(section) {
            return None;
        }
        let first = section.scopes().first();
        if let Some(scope) = first
            && !self.scope_matches(scope, &self.rows())
        {
            return None;
        }
        let rows_card = || {
            let scope = first.expect("a page with a rows card");
            self.rows_card(section.title(), scope)
        };
        Some(match section {
            SettingsSection::PolicyIssues => self.issues_card(section, self.policy_issues()),
            SettingsSection::SettingsIssues => self.issues_card(section, self.settings_issues()),
            SettingsSection::Appearance => {
                let card = rows_card().push(
                    text(strings::NOTE_GRAPHICS_RESTART)
                        .size(12)
                        .style(secondary_text),
                );
                match self.graphics_in_use.as_deref() {
                    Some(in_use) => card.push(text(in_use).size(12).style(secondary_text)),
                    None => card,
                }
            }
            SettingsSection::Updates
            | SettingsSection::Network
            | SettingsSection::Vault
            | SettingsSection::Logging
            | SettingsSection::Panels => rows_card(),
            SettingsSection::Automation => rows_card().push(
                text(strings::NOTE_SCRIPT_LIBRARY_RESTART)
                    .size(12)
                    .style(secondary_text),
            ),
            SettingsSection::Protocols => protocol_defaults_card(),
            SettingsSection::FileSystem => self.file_system_card(first.expect("a rows card")),
            SettingsSection::ImportExport => import_export_card(),
            SettingsSection::About => about_card(),
        })
    }

    /// The cards a page shows below its first card, in order.
    pub(super) fn more_cards<'a>(
        &'a self,
        section: SettingsSection,
        themes: &'a ThemeCatalog,
    ) -> Vec<SectionCard<'a, Message>> {
        if !self.is_shown(section) || !self.section_matches(section) {
            return Vec::new();
        }
        let rows = self.rows();
        let later = |index: usize| {
            section
                .scopes()
                .get(index)
                .filter(|scope| self.scope_matches(scope, &rows))
        };
        match section {
            SettingsSection::Panels => later(1)
                .map(|scope| self.rows_card(strings::SECTION_SEND_TO_SESSIONS, scope))
                .into_iter()
                .chain(later(2).map(|scope| self.rows_card(strings::SECTION_TABS, scope)))
                .chain(
                    later(3).map(|scope| self.rows_card(strings::SECTION_SESSION_HISTORY, scope)),
                )
                .chain(later(4).map(|scope| self.rows_card(strings::SECTION_DOWNLOADS, scope)))
                .chain(
                    later(5)
                        .map(|scope| self.rows_card(strings::SECTION_MOUSE_AND_SCROLLING, scope)),
                )
                .collect(),
            SettingsSection::Appearance => later(1)
                .map(|scope| self.windows_card(scope))
                .into_iter()
                .chain(later(2).map(|scope| self.rows_card(strings::SECTION_TYPOGRAPHY, scope)))
                .chain(later(3).map(|_| self.custom_themes_card(themes)))
                .collect(),
            SettingsSection::Automation => later(1)
                .map(|scope| self.scheduled_card(scope))
                .into_iter()
                .chain(later(2).map(|_| self.allowed_scripts_card()))
                .collect(),
            SettingsSection::Protocols => later(1)
                .map(|scope| {
                    self.rows_card(strings::SECTION_SSH_HOST_KEYS, scope).push(
                        text(strings::NOTE_HOST_KEYS_NEXT_SESSION)
                            .size(12)
                            .style(secondary_text),
                    )
                })
                .into_iter()
                .chain(later(2).map(|scope| self.rows_card(strings::SECTION_SMART_CARD, scope)))
                .chain(later(3).map(|scope| self.rows_card(strings::SECTION_SECURITY, scope)))
                .collect(),
            _ => Vec::new(),
        }
    }

    /// The kinds of dialog window whose switch is off.
    pub(super) fn unremembered_windows(&self) -> usize {
        ChildKind::ALL
            .iter()
            .filter(|kind| {
                self.effective
                    .windows_not_remembered
                    .contains(kind.key().name())
            })
            .count()
    }

    /// Whether Enable all (`remembered`) or Disable all would change any switch.
    pub(super) fn window_memory_all_changes(&self, remembered: bool) -> bool {
        let off = self.unremembered_windows();
        if remembered {
            off > 0
        } else {
            off < ChildKind::ALL.len()
        }
    }

    /// The Windows card of the Appearance page: one switch per kind of dialog window. A search
    /// that matches only its row leaves out the introduction.
    pub(super) fn windows_card<'a>(&'a self, scope: &CardScope) -> SectionCard<'a, Message> {
        let mut card = SectionCard::new(strings::SECTION_WINDOWS);
        if self.keywords_match(scope) {
            card = card.push(
                text(strings::WINDOWS_INTRO)
                    .size(style::TEXT_SM)
                    .style(secondary_text),
            );
        }
        for row in &self.scope_rows(scope) {
            card = card.push(self.row_view(row));
        }
        card
    }

    /// The Scheduled card of the Automation page: the Pause automatic runs row, then one line per
    /// scheduled trigger with its checkbox and Remove button. A search that matches only the
    /// pause row leaves out the list.
    pub(super) fn scheduled_card<'a>(&'a self, scope: &CardScope) -> SectionCard<'a, Message> {
        let mut card = SectionCard::new(strings::SECTION_SCHEDULED);
        for row in &self.scope_rows(scope) {
            card = card.push(self.row_view(row));
        }
        if !self.keywords_match(scope) {
            return card;
        }
        card = card.push(
            text(strings::SCHEDULED_INTRO)
                .size(style::TEXT_SM)
                .style(secondary_text),
        );
        if let Some(reason) = &self.scheduled_error {
            card = card.push(text(strings::scheduled_failed(reason)).style(text::danger));
        }
        if self.scheduled.is_empty() {
            card = card.push(text(strings::NO_SCHEDULED).style(secondary_text));
        }
        for trigger in &self.scheduled {
            let label = format!(
                "{} - {}",
                trigger.identity.as_str(),
                strings::trigger_spec_phrase(&trigger.spec)
            );
            let toggled = trigger.clone();
            card = card.push(
                row![
                    container(
                        key_check(trigger.spec.enabled)
                            .label(label)
                            .on_toggle(move |on| Message::ScheduledToggled(toggled.clone(), on))
                    )
                    .width(Length::Fill),
                    ButtonKind::Secondary
                        .button(strings::BUTTON_REMOVE_SCHEDULED)
                        .on_press(Message::RemoveScheduled(trigger.clone())),
                ]
                .spacing(style::SPACE_SM)
                .align_y(iced::Alignment::Center),
            );
        }
        card
    }

    /// The Allowed scripts card of the Automation page: one line per allowed script with its
    /// Revoke button.
    pub(super) fn allowed_scripts_card<'a>(&'a self) -> SectionCard<'a, Message> {
        let mut card = SectionCard::new(strings::SECTION_ALLOWED_SCRIPTS).push(
            text(strings::ALLOWED_SCRIPTS_INTRO)
                .size(style::TEXT_SM)
                .style(secondary_text),
        );
        if let Some(reason) = &self.allowed_scripts_error {
            card = card.push(text(strings::allowed_scripts_failed(reason)).style(text::danger));
        }
        if self.allowed_scripts.is_empty() {
            card = card.push(text(strings::NO_ALLOWED_SCRIPTS).style(secondary_text));
        }
        for script in &self.allowed_scripts {
            let mut name = column![text(script.identity.as_str())];
            if !script.found {
                name = name.push(
                    text(strings::ALLOWED_SCRIPT_NOT_FOUND)
                        .size(style::TEXT_SM)
                        .style(secondary_text),
                );
            }
            card = card.push(
                row![
                    container(name).width(Length::Fill),
                    ButtonKind::Secondary
                        .button(strings::BUTTON_REVOKE_SCRIPT)
                        .on_press(Message::RevokeAllowedScript(script.identity.clone())),
                ]
                .spacing(style::SPACE_SM)
                .align_y(iced::Alignment::Center),
            );
        }
        card
    }

    /// A card titled `title` holding the rows of `scope` the search lets through.
    pub(super) fn rows_card<'a>(
        &'a self,
        title: &'static str,
        scope: &CardScope,
    ) -> SectionCard<'a, Message> {
        let mut card = SectionCard::new(title);
        for row in &self.scope_rows(scope) {
            card = card.push(self.row_view(row));
        }
        card
    }

    /// A card listing `issues` the search lets through, the values of one source that were not
    /// used.
    pub(super) fn issues_card<'a>(
        &self,
        section: SettingsSection,
        issues: impl Iterator<Item = &'a PolicyIssue>,
    ) -> SectionCard<'a, Message> {
        let mut card = SectionCard::new(section.title());
        for issue in issues.filter(|issue| self.issue_matches(issue)) {
            card = card.push(text(strings::policy_issue(issue)).style(text::warning));
        }
        card
    }

    /// The File system card: the folders, when the search is empty or matches the card's keywords.
    pub(super) fn file_system_card<'a>(&'a self, scope: &CardScope) -> SectionCard<'a, Message> {
        let whole = self.keywords_match(scope);
        let mut card = SectionCard::new(SettingsSection::FileSystem.title());
        if whole {
            card = card.push(
                text(strings::FILE_SYSTEM_INTRO)
                    .size(style::TEXT_SM)
                    .style(secondary_text),
            );
            if self.paths.as_ref().is_some_and(AppPaths::is_portable) {
                card = card.push(
                    text(strings::FILE_SYSTEM_PORTABLE)
                        .size(style::TEXT_SM)
                        .style(secondary_text),
                );
            }
        }
        if whole {
            for folder in self.folders() {
                card = card.push(folder_view(&folder));
            }
        }
        card
    }

    pub(super) fn custom_themes_card<'a>(
        &'a self,
        themes: &'a ThemeCatalog,
    ) -> SectionCard<'a, Message> {
        let mut card = SectionCard::new(strings::SECTION_CUSTOM_THEMES).push(
            ButtonKind::Primary
                .button(strings::BUTTON_NEW_CUSTOM_THEME)
                .on_press(Message::NewCustomTheme),
        );
        if themes.errors.is_empty() && themes.custom().next().is_none() {
            card = card.push(text(strings::NO_CUSTOM_THEMES).style(secondary_text));
        }
        for theme in themes.custom() {
            card = card.push(self.custom_theme_row(theme));
        }
        for failure in &themes.errors {
            card = card.push(
                row![
                    container(
                        text(strings::theme_load_failed(&failure.path, &failure.error))
                            .style(text::danger)
                    )
                    .width(Length::Fill),
                    ButtonKind::Danger
                        .button(strings::BUTTON_THEME_DELETE)
                        .on_press(Message::DeleteBrokenTheme(failure.path.clone())),
                ]
                .spacing(style::SPACE_SM)
                .align_y(iced::Alignment::Center),
            );
        }
        card
    }
}

/// One folder of the File system section: the Open button first, which says why it is
/// unavailable while the folder does not exist, then the folder's name and its path.
pub(super) fn folder_view<'a>(folder: &FolderRow) -> Element<'a, Message> {
    let reason = (!folder.exists).then_some(strings::FOLDER_MISSING);
    let open = ButtonKind::Secondary
        .button(strings::BUTTON_OPEN_FOLDER)
        .on_press_maybe(folder.exists.then_some(Message::OpenFolder(folder.kind)));
    row![
        with_reason(open, reason, Position::Top),
        text(folder.kind.label()).width(140),
        text(folder.path.display().to_string())
            .size(style::TEXT_SM)
            .style(secondary_text)
            .width(Length::Fill),
    ]
    .spacing(style::SPACE_SM)
    .align_y(iced::Alignment::Center)
    .into()
}

/// The card that says where the terminal input options, the remote action bar and the tab
/// text went, with the button that opens them.
pub(super) fn protocol_defaults_card<'a>() -> SectionCard<'a, Message> {
    SectionCard::new(strings::SECTION_PROTOCOL_DEFAULTS)
        .push(
            text(strings::PROTOCOL_DEFAULTS_INTRO)
                .size(style::TEXT_SM)
                .style(secondary_text),
        )
        .push(
            ButtonKind::Secondary
                .button(strings::BUTTON_OPEN_PROTOCOL_PROFILES)
                .on_press(Message::OpenProtocolProfiles),
        )
}

/// The About section: what the program is, which build this is and the buttons that open the
/// project's pages.
pub(super) fn about_card<'a>() -> SectionCard<'a, Message> {
    let fact = |label: &'static str, value: String| {
        row![text(label).width(LABEL_WIDTH), text(value)].spacing(12)
    };
    let link = |label: &'static str, page: ProjectLink| {
        ButtonKind::Secondary
            .button(label)
            .on_press(Message::OpenLink(page))
    };
    let version = strings::about_version(
        transitus_core::build_info::RELEASE_VERSION_TEXT,
        transitus_core::build_info::is_release_build(),
    );
    SectionCard::new(SettingsSection::About.title())
        .push(fact(
            strings::LABEL_ABOUT_NAME,
            strings::APP_NAME.to_owned(),
        ))
        .push(fact(strings::LABEL_ABOUT_VERSION, version))
        .push(fact(
            strings::LABEL_ABOUT_DESCRIPTION,
            env!("CARGO_PKG_DESCRIPTION").to_owned(),
        ))
        .push(fact(
            strings::LABEL_ABOUT_LICENSE,
            strings::about_license(env!("CARGO_PKG_LICENSE")),
        ))
        .push(fact(
            strings::LABEL_ABOUT_PLATFORM,
            strings::about_platform(std::env::consts::OS, std::env::consts::ARCH),
        ))
        .push(
            row![
                link(strings::BUTTON_ABOUT_REPOSITORY, ProjectLink::Repository),
                link(strings::BUTTON_ABOUT_LICENSE, ProjectLink::License),
                link(strings::BUTTON_ABOUT_RELEASES, ProjectLink::Releases),
                link(strings::BUTTON_ABOUT_ISSUES, ProjectLink::Issues),
            ]
            .spacing(style::SPACE_SM),
        )
        .push(
            text(strings::ABOUT_THIRD_PARTY_NOTE)
                .size(style::TEXT_SM)
                .style(secondary_text),
        )
}

/// The Import and export section: what it does and a button per mode, each saying why it is
/// unavailable while its mode is.
pub(super) fn import_export_card<'a>() -> SectionCard<'a, Message> {
    let button = |direction: Direction, label: &'static str| {
        let available = direction.is_available();
        let button = ButtonKind::Secondary
            .button(label)
            .on_press_maybe(available.then_some(Message::OpenImportExport(direction)));
        let reason = (!available).then_some(strings::IMPORT_NOT_AVAILABLE);
        with_reason(button, reason, Position::Top)
    };
    SectionCard::new(SettingsSection::ImportExport.title())
        .push(
            text(strings::IMPORT_EXPORT_INTRO)
                .size(style::TEXT_SM)
                .style(secondary_text),
        )
        .push(
            row![
                button(Direction::Export, strings::BUTTON_EXPORT),
                button(Direction::Import, strings::BUTTON_IMPORT),
            ]
            .spacing(style::SPACE_SM),
        )
}
