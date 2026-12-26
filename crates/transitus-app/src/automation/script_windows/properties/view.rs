//! The sections and controls of a properties window.

use iced::widget::{column, container, row, text};

use super::*;

impl PropertiesWindow {
    pub fn view(&self) -> Element<'_, Message> {
        let caps = &self.details.caps;
        let mut body = column![self.overview()].spacing(style::SPACE_MD);
        body = body.push(
            row![
                container(self.permissions()).width(Length::FillPortion(1)),
                container(self.behaviors()).width(Length::FillPortion(1)),
            ]
            .spacing(style::SPACE_MD),
        );
        // The parameters are unknown until the manifest reads without error.
        if !caps.pending && caps.error.is_none() {
            if self.draft.is_some() {
                body = body.push(self.schedule_footer());
            }
            body = body.push(self.parameters());
            if self.draft.is_some() {
                body = body.push(self.schedule_section());
            }
        }
        let dirty = self.draft.as_ref().is_some_and(SettingsDraft::is_dirty);
        let page = column![
            container(WindowHeader::new(self.details.display_name.as_str()))
                .padding(style::SPACE_SM)
                .width(Length::Fill),
            style::scroll_form(container(body).padding(style::SPACE_SM).width(Length::Fill))
                .height(Length::Fill),
            container(
                ButtonRow::new()
                    .push(
                        ButtonKind::Primary
                            .button(strings::SCRIPT_PROPS_SAVE)
                            .id(SAVE_ID)
                            .on_press_maybe(self.can_save().then_some(Message::Save)),
                    )
                    .push(
                        ButtonKind::Secondary
                            .button(strings::SCRIPT_PROPS_RESET)
                            .id(RESET_ID)
                            .on_press_maybe((dirty && !self.saving).then_some(Message::Reset)),
                    )
                    .push(
                        ButtonKind::Secondary
                            .button(strings::SCRIPT_WINDOW_CLOSE)
                            .id(CLOSE_ID)
                            .on_press(Message::Close),
                    ),
            )
            .padding(style::SPACE_SM)
            .width(Length::Fill)
            .style(style::bar),
        ]
        .height(Length::Fill);
        let question = self
            .allow_question()
            .map(|question| (question, Message::CancelAllow))
            .or_else(|| Some((self.consent_question()?, Message::CancelConsent)))
            .or_else(|| Some((self.discard_question()?, Message::KeepEditing)));
        let (page, cancel) = match question {
            Some((question, cancel)) => (popup::over(page.into(), question), cancel),
            None => (page.into(), Message::Cancel),
        };
        ModalKeys::new("script-properties")
            .with_tab_traversal()
            .cancel(cancel)
            .wrap(page)
    }

    /// The question before this script is added to a secret's allowed list; Cancel is the
    /// safe answer and has the focus.
    pub(super) fn allow_question(&self) -> Option<Popup<'_, Message>> {
        let name = self.allowing.as_ref()?;
        let script = self.details.caps.identity.as_ref()?;
        Some(Popup::confirm(
            ALLOW_POPUP,
            strings::script_props_allow_title(name.as_str()),
            strings::script_props_allow_question(script.as_str(), name.as_str()),
            strings::SCRIPT_PROPS_ALLOW,
            Message::ConfirmAllow,
            Message::CancelAllow,
        ))
    }

    fn discard_question(&self) -> Option<Popup<'_, Message>> {
        self.asking_discard
            .then(|| discard_question(DISCARD_POPUP, Message::KeepEditing, Message::Discard))
    }

    pub(super) fn overview(&self) -> Element<'_, Message> {
        let location = match self.details.location {
            Location::Library => strings::SCRIPT_PROPS_LIBRARY,
            Location::Builtin => strings::SCRIPTS_BUILTIN_HEADING,
        };
        let path = self.details.path.display().to_string();
        let caps = &self.details.caps;
        let rows = KeyValueRows::new()
            .push_text(
                strings::SCRIPT_PROPS_NAME,
                self.details.display_name.clone(),
            )
            .push_text(strings::SCRIPT_PROPS_LOCATION, location)
            .push_text(strings::SCRIPT_PROPS_PATH, path)
            .push_text(
                strings::SCRIPT_PROPS_LANGUAGE,
                self.details.engine.to_string(),
            );
        let mut body = column![rows].spacing(style::SPACE_SM);
        if !caps.pending && caps.error.is_none() {
            body = body.push(match &caps.description {
                Some(description) => Self::line(description.clone()),
                None => Self::note(strings::SCRIPT_PROPS_NO_DESCRIPTION.to_owned()),
            });
        }
        Self::section(strings::SCRIPT_PROPS_OVERVIEW, body)
    }

    pub(super) fn permissions(&self) -> Element<'_, Message> {
        let caps = &self.details.caps;
        let mut body = column![].spacing(style::SPACE_XS);
        if caps.pending {
            body = body.push(Self::line(strings::SCRIPTS_CAPS_READING.to_owned()));
        } else if let Some(error) = &caps.error {
            body = body.push(Self::line(strings::scripts_manifest_error(error)));
        } else {
            if caps.permissions.is_empty() {
                body = body.push(Self::line(strings::SCRIPTS_NO_API.to_owned()));
            }
            for permission in &caps.permissions {
                let hint = permission
                    .hint
                    .map_or_else(String::new, |hint| format!("- {hint}"));
                body = body.push(
                    row![
                        text(permission.name.as_str()).size(style::TEXT_BASE),
                        text(hint)
                            .size(style::TEXT_BASE)
                            .style(crate::theme::secondary_text),
                    ]
                    .spacing(style::SPACE_SM),
                );
            }
            for &(allows, count) in &caps.extras {
                body = body.push(Self::line(strings::script_props_extra(allows, count)));
            }
            body = body.push(self.grant()).push(self.consent());
        }
        Self::section(strings::SCRIPT_PROPS_PERMISSIONS, body)
    }

    /// Whether the risky grants need consent and have it, with Review and allow while they wait
    /// for one the script can be given.
    pub(super) fn consent(&self) -> Element<'_, Message> {
        let caps = &self.details.caps;
        let mut body = column![Self::line(
            strings::scripts_consent(caps.consent).to_owned()
        )]
        .spacing(style::SPACE_XS);
        if caps.consent == ConsentState::Needed && caps.consent_review.is_some() {
            body = body.push(
                ButtonKind::Secondary
                    .compact(strings::SCRIPT_CONSENT_REVIEW)
                    .id(REVIEW_CONSENT_ID)
                    .on_press_maybe(self.offers_consent().then_some(Message::ReviewConsent)),
            );
        }
        if caps.consent == ConsentState::Allowed && caps.consent_revoke.is_some() {
            body = body.push(
                ButtonKind::Secondary
                    .compact(strings::SCRIPT_CONSENT_REVOKE)
                    .id(REVOKE_CONSENT_ID)
                    .on_press_maybe(self.offers_revoke().then_some(Message::RevokeConsent)),
            );
        }
        if let Some(error) = &self.consent_error {
            body = body.push(
                text(error.as_str())
                    .size(style::TEXT_BASE)
                    .style(text::danger),
            );
        }
        body.into()
    }

    /// The question before the script's risky grants are allowed without running it, asked
    /// with the run-time question's words; Cancel is the safe answer and has the focus.
    pub(super) fn consent_question(&self) -> Option<Popup<'_, Message>> {
        if !self.reviewing_consent {
            return None;
        }
        let review = self.details.caps.consent_review.as_ref()?;
        Some(review.popup(
            CONSENT_POPUP,
            Message::ConfirmConsent,
            Message::CancelConsent,
        ))
    }

    /// Where the permissions come from, and for a script without a manifest the SHA-256 a
    /// grant must pin.
    pub(super) fn grant(&self) -> Element<'_, Message> {
        match &self.details.caps.grant {
            GrantStatus::Manifest => Self::line(strings::SCRIPT_PROPS_OWN_MANIFEST.to_owned()),
            GrantStatus::Granted => Self::line(strings::SCRIPTS_GRANTED.to_owned()),
            GrantStatus::Ungranted { problem, .. } => {
                let mut body = column![].spacing(style::SPACE_XS);
                if let Some(problem) = problem {
                    body = body.push(Self::line(problem.clone()));
                }
                body.push(Self::line(strings::SCRIPT_PROPS_NO_MANIFEST.to_owned()))
                    .push(
                        KeyValueRows::new().push(
                            strings::SCRIPT_PROPS_SHA256,
                            row![
                                container(
                                    text_editor(&self.sha256)
                                        .on_action(Message::Edit)
                                        .style(style::text_editor)
                                        .font(Font::MONOSPACE)
                                        .size(style::TEXT_BASE)
                                        .padding(style::SPACE_XS)
                                        .wrapping(text::Wrapping::WordOrGlyph),
                                )
                                .width(Length::Fill),
                                ButtonKind::Secondary
                                    .compact(strings::SCRIPT_PROPS_COPY)
                                    .id(COPY_ID)
                                    .on_press(Message::CopySha256),
                            ]
                            .spacing(style::SPACE_SM)
                            .align_y(iced::Alignment::Center),
                        ),
                    )
                    .into()
            }
        }
    }

    /// The user's choices for the script against what it declares. While the declarations are
    /// unknown (still reading, or an error) the controls are off and the store is not touched.
    pub(super) fn behaviors(&self) -> Element<'_, Message> {
        let caps = &self.details.caps;
        let editable = self.editable();
        let mut body = column![].spacing(style::SPACE_SM);
        if caps.pending {
            body = body.push(Self::line(strings::SCRIPTS_CAPS_READING.to_owned()));
        } else if let Some(error) = &caps.error {
            body = body.push(Self::line(strings::scripts_manifest_error(error)));
        } else if self.draft.is_none() {
            body = body.push(Self::line(strings::SCRIPT_PROPS_NO_IDENTITY.to_owned()));
        }
        let known = !caps.pending && caps.error.is_none();
        let has_parameters = !caps.parameters.is_empty();
        let draft = self.draft.as_ref();
        let mut ask_notes = vec![
            strings::script_props_declared(strings::script_props_ask(caps.declared_ask)),
            strings::script_props_in_use(strings::script_props_ask(caps.ask)),
        ];
        if known && !has_parameters {
            ask_notes.push(strings::SCRIPT_PROPS_ASK_NOTHING.to_owned());
        }
        let window_notes = vec![
            strings::script_props_declared(strings::script_props_result_window(
                caps.declared_result_window,
            )),
            strings::script_props_in_use(strings::script_props_result_window(caps.result_window)),
        ];
        body = body.push(
            KeyValueRows::new()
                .push(
                    strings::SCRIPT_PROPS_ASK_ROW,
                    Self::choice(
                        &AskChoice::ALL,
                        AskChoice::of(draft.and_then(SettingsDraft::ask)),
                        editable && has_parameters,
                        Message::Ask,
                        ASK_ID,
                        ask_notes,
                    ),
                )
                .push(
                    strings::SCRIPT_PROPS_RESULT_ROW,
                    Self::choice(
                        &WindowChoice::ALL,
                        WindowChoice::of(draft.and_then(SettingsDraft::result_window)),
                        editable,
                        Message::ResultWindow,
                        RESULT_ID,
                        window_notes,
                    ),
                ),
        );
        if let Some(problem) = &caps.settings_problem {
            body = body.push(Self::warning(strings::script_props_settings_problem(
                problem,
            )));
        }
        if !caps.stale.is_empty() {
            for stale in &caps.stale {
                body = body.push(Self::warning(strings::script_props_stale(
                    &stale.name,
                    &stale.reason,
                )));
            }
            body = body.push(
                ButtonKind::Secondary
                    .compact(strings::SCRIPT_PROPS_REMOVE_STALE)
                    .id(REMOVE_STALE_ID)
                    .on_press_maybe(editable.then_some(Message::RemoveStale)),
            );
        }
        if let Some(error) = &self.save_error {
            body = body.push(Self::warning(strings::script_props_save_failed(error)));
        }
        Self::section(strings::SCRIPT_PROPS_BEHAVIORS, body)
    }

    /// A selector over `options` showing `selected`, with `notes` below it; it offers nothing
    /// to pick unless `enabled`.
    pub(super) fn choice<'a, T>(
        options: &'static [T],
        selected: T,
        enabled: bool,
        on_select: impl Fn(T) -> Message + 'a,
        id: &'static str,
        notes: Vec<String>,
    ) -> Element<'a, Message>
    where
        T: ToString + PartialEq + Clone + 'a,
    {
        let options: &'static [T] = if enabled { options } else { &[] };
        let mut cell =
            column![key_select(options, Some(selected), on_select).id(id)].spacing(style::SPACE_XS);
        for note in notes {
            cell = cell.push(
                text(note)
                    .size(style::TEXT_SM)
                    .style(crate::theme::secondary_text)
                    .wrapping(text::Wrapping::WordOrGlyph),
            );
        }
        cell.into()
    }

    /// The schedule of the draft, when there is one.
    fn schedule_view(&self) -> Option<ScheduleView<'_>> {
        let draft = self.draft.as_ref()?;
        Some(ScheduleView {
            draft: draft.schedule(),
            editable: self.schedule_takes_triggers(),
            context: &self.schedule,
            warnings: self.schedule_warnings(),
        })
    }

    /// When the script runs by itself.
    pub(super) fn schedule_section(&self) -> Element<'_, Message> {
        match self.schedule_view() {
            Some(schedule) => Self::section(strings::SCRIPT_PROPS_SCHEDULE, schedule.controls()),
            None => column![].into(),
        }
    }

    /// The last automatic runs, the next run and why a trigger may not work.
    pub(super) fn schedule_footer(&self) -> Element<'_, Message> {
        match self.schedule_view() {
            Some(schedule) => schedule.footer(),
            None => column![].into(),
        }
    }

    /// Why a trigger switched on in the draft would not run, in words.
    pub(super) fn schedule_warnings(&self) -> Vec<String> {
        let Some(draft) = self.draft.as_ref() else {
            return Vec::new();
        };
        let kinds = draft.schedule().enabled_kinds();
        if kinds.is_empty() {
            return Vec::new();
        }
        let caps = &self.details.caps;
        let mut warnings = Vec::new();
        if !self.schedule.forbidden && self.schedule.paused {
            warnings.push(strings::SCHEDULE_PAUSED.to_owned());
        }
        for parameter in &caps.parameters {
            if !parameter.required {
                continue;
            }
            if parameter.field.field_type == FormFieldType::Secret {
                if draft
                    .param(&parameter.name)
                    .is_none_or(|param| param.binding().is_none())
                {
                    warnings.push(strings::schedule_param_needs_secret(&parameter.name));
                }
            } else if parameter.default.is_none() {
                warnings.push(strings::schedule_param_needs_default(&parameter.name));
            }
        }
        if caps.needs_vault {
            let locks = kinds.contains(&TriggerKind::OnVaultLock);
            if locks {
                warnings.push(strings::SCHEDULE_LOCK_SKIPS.to_owned());
            }
            if kinds.iter().any(|kind| *kind != TriggerKind::OnVaultLock) {
                warnings.push(strings::SCHEDULE_WAITS_FOR_VAULT.to_owned());
            }
        }
        let secret_parameter = caps
            .parameters
            .iter()
            .any(|parameter| parameter.field.field_type == FormFieldType::Secret);
        if secret_parameter && self.secrets_forbidden() {
            warnings.push(strings::SCHEDULE_SECRETS_OFF.to_owned());
        }
        if self.details.location == Location::Builtin && !self.schedule.builtin_runs {
            warnings.push(strings::SCHEDULE_BUILTIN_OFF.to_owned());
        }
        warnings
    }

    pub(super) fn parameters(&self) -> Element<'_, Message> {
        let caps = &self.details.caps;
        let mut body = column![].spacing(style::SPACE_SM);
        if caps.parameters.is_empty() {
            body = body.push(Self::line(strings::SCRIPT_PROPS_NO_PARAMETERS.to_owned()));
        } else if let Some(scopes) = self.scope_block() {
            body = body.push(scopes);
        }
        for parameter in &caps.parameters {
            body = body.push(self.parameter(parameter));
        }
        Self::section(strings::SCRIPT_PROPS_PARAMETERS, body)
    }

    /// The list that picks whose defaults the parameters below edit, and the summary of the
    /// sessions and protocol profiles that have some. A saved scope whose session or profile
    /// is gone is listed as missing, so it can be removed.
    pub(super) fn scope_block(&self) -> Option<Element<'_, Message>> {
        let draft = self.draft.as_ref()?;
        let summary: Vec<(ScopeTarget, usize)> = draft.scoped_defaults().collect();
        let choices = self.scope_names.choices();
        if choices.len() == 1 && summary.is_empty() {
            return None;
        }
        let selected = choices
            .iter()
            .find(|choice| choice.target == draft.selected())
            .cloned();
        // A list with nothing to pick shows the choice and offers no change.
        let options = if self.editable() { choices } else { Vec::new() };
        let picker = key_select(options, selected, |choice: ScopeChoice| {
            Message::SelectScope(choice.target)
        })
        .width(Length::Fixed(320.0));
        let mut block = column![
            row![
                text(strings::SCRIPT_PROPS_SCOPE_ROW).size(style::TEXT_BASE),
                picker
            ]
            .spacing(style::SPACE_SM),
            Self::note(strings::SCRIPT_PROPS_SCOPE_NOTE.to_owned()),
        ]
        .spacing(style::SPACE_XS);
        if !summary.is_empty() {
            block = block.push(Self::note(strings::SCRIPT_PROPS_SCOPED_DEFAULTS.to_owned()));
        }
        for (target, count) in summary {
            block = block.push(self.scope_summary(target, count));
        }
        Some(
            container(block)
                .padding(style::SPACE_SM)
                .width(Length::Fill)
                .style(style::card)
                .into(),
        )
    }

    /// One row of the scoped defaults: whose, how many, and Remove.
    pub(super) fn scope_summary(&self, target: ScopeTarget, count: usize) -> Element<'_, Message> {
        let whose = self.scope_names.label(target).unwrap_or_else(|| {
            match (target, self.scope_names.known) {
                (ScopeTarget::Session(_), true) => {
                    strings::SCRIPT_PROPS_SCOPE_MISSING_SESSION.to_owned()
                }
                (ScopeTarget::Profile(_), true) => {
                    strings::SCRIPT_PROPS_SCOPE_MISSING_PROFILE.to_owned()
                }
                (_, false) => target.to_string(),
            }
        });
        row![
            text(format!(
                "{whose}, {}",
                strings::script_props_scope_count(count)
            ))
            .size(style::TEXT_BASE)
            .width(Length::Fill),
            ButtonKind::Secondary
                .compact(strings::SCRIPT_PROPS_SCOPE_REMOVE)
                .on_press_maybe(self.editable().then_some(Message::RemoveScope(target))),
        ]
        .spacing(style::SPACE_SM)
        .into()
    }

    /// The ask mode runs would use with the draft's choice.
    pub(super) fn drafted_ask(&self) -> AskMode {
        let caps = &self.details.caps;
        match &self.draft {
            Some(draft) => draft.ask().map_or(caps.declared_ask, AskMode::from),
            None => caps.ask,
        }
    }

    /// The control that edits the default of a parameter that is not a secret.
    pub(super) fn default_control<'a>(
        parameter: &ParamSummary,
        input: &'a DefaultInput,
    ) -> Element<'a, Message> {
        let name = parameter.name.clone();
        let label = field::labelled(parameter.label.as_deref(), &parameter.name);
        let on_edit = move |edit| Message::Default(name.clone(), edit);
        field::control(
            input.field(),
            input.entry(),
            label,
            on_edit,
            &mut FocusSlot::none(),
        )
    }

    /// The error of a typed default and what a run does without one; empty when neither
    /// applies.
    pub(super) fn default_notes<'a>(
        &self,
        parameter: &ParamSummary,
        param: &ParamDraft,
        scoped: bool,
    ) -> Option<Element<'a, Message>> {
        let mut notes = column![].spacing(style::SPACE_XS);
        let mut any = false;
        if let Some(error) = param.error() {
            notes = notes.push(Self::warning(error));
            any = true;
        }
        let has_value = param
            .to_override()
            .is_ok_and(|chosen| chosen.default.is_some());
        if !has_value && let Some(note) = self.no_default_note(parameter, scoped) {
            notes = notes.push(note);
            any = true;
        }
        any.then(|| notes.into())
    }

    /// What a run does with a required parameter that has no default of any kind.
    pub(super) fn no_default_note<'a>(
        &self,
        parameter: &ParamSummary,
        scoped: bool,
    ) -> Option<Element<'a, Message>> {
        (!scoped && parameter.required && parameter.declared_default.is_none()).then(|| {
            Self::note(
                if self.drafted_ask() == AskMode::Never {
                    strings::SCRIPT_PROPS_NO_DEFAULT_REFUSED
                } else {
                    strings::SCRIPT_PROPS_NO_DEFAULT_ASKS
                }
                .to_owned(),
            )
        })
    }

    /// The Use default check of a parameter: on while the user has no default of their own.
    pub(super) fn use_default_check<'a>(
        &self,
        parameter: &ParamSummary,
        param: &ParamDraft,
    ) -> Element<'a, Message> {
        let name = parameter.name.clone();
        key_check(!param.is_overriding())
            .label(strings::SCRIPT_PROPS_USE_DEFAULT)
            .on_toggle_maybe(
                self.editable()
                    .then_some(move |on| Message::UseDefault(name.clone(), on)),
            )
            .into()
    }

    /// The default a run starts with while Use default is on, read-only.
    pub(super) fn inherited_control<'a>(
        &self,
        parameter: &ParamSummary,
        input: &DefaultInput,
        scoped: bool,
    ) -> Element<'a, Message> {
        let shown = input.inherited_text().filter(|shown| !shown.is_empty());
        let note = shown
            .is_none()
            .then(|| self.no_default_note(parameter, scoped))
            .flatten();
        // The note already says there is no default.
        match (shown, note) {
            (Some(shown), _) => Self::line(shown),
            (None, Some(note)) => note,
            (None, None) => Self::line(strings::SCRIPT_PROPS_NO_DEFAULT.to_owned()),
        }
    }

    /// The list that picks whether a parameter's default is typed here or read from a vault
    /// entry field.
    pub(super) fn source_control<'a>(
        &'a self,
        parameter: &'a ParamSummary,
        param: &'a ParamDraft,
    ) -> Element<'a, Message> {
        let choices = SourceChoice::all();
        let selected = choices
            .iter()
            .find(|choice| choice.source == param.source())
            .cloned();
        let options = if self.editable() { choices } else { Vec::new() };
        let name = parameter.name.clone();
        key_select(options, selected, move |choice: SourceChoice| {
            Message::Source(name.clone(), choice.source)
        })
        .into()
    }

    pub(super) fn parameter<'a>(&'a self, parameter: &'a ParamSummary) -> Element<'a, Message> {
        let header = ParamHeader::new(
            &parameter.name,
            parameter.kind,
            parameter.required,
            parameter.label.as_deref(),
        );
        let mut body = column![header.view()].spacing(style::SPACE_XS);
        if let Some(description) = parameter.description.as_deref() {
            body = body.push(Self::line(description.to_owned()));
        }
        let scope = self.draft.as_ref().and_then(SettingsDraft::selected_scope);
        let param = match scope {
            Some(scope) => scope.param(&parameter.name),
            None => self
                .draft
                .as_ref()
                .and_then(|draft| draft.param(&parameter.name)),
        };
        match param {
            Some(param) if parameter.field.field_type == FormFieldType::Secret => {
                body = body.push(self.secret_control(parameter, param));
            }
            Some(param) => {
                if let Some(input) = param.default_input() {
                    let check = self.use_default_check(parameter, param);
                    if param.is_overriding() {
                        let mut line = row![check, self.source_control(parameter, param)]
                            .spacing(style::SPACE_SM)
                            .align_y(iced::Alignment::Center);
                        match param.source() {
                            ParamSource::Vault => {
                                body = body.push(line).push(self.vault_control(parameter, param));
                            }
                            ParamSource::Literal => {
                                let control = Self::default_control(parameter, input);
                                // A one-line control shares the row; a tall one sits below it.
                                if matches!(input.entry(), Entry::Text(_) | Entry::Check(_)) {
                                    line = line.push(control);
                                    body = body.push(line);
                                } else {
                                    body = body.push(line).push(control);
                                }
                                if let Some(notes) =
                                    self.default_notes(parameter, param, scope.is_some())
                                {
                                    body = body.push(notes);
                                }
                            }
                        }
                    } else {
                        body = body.push(check).push(self.inherited_control(
                            parameter,
                            input,
                            scope.is_some(),
                        ));
                    }
                }
            }
            None if scope.is_some() => {
                body = body.push(Self::note(strings::SCRIPT_PROPS_SCOPE_SECRET.to_owned()));
            }
            None => {
                if let Some(default) = &parameter.declared_default {
                    body = body.push(Self::note(strings::script_props_declared_default(default)));
                }
            }
        }
        container(body)
            .padding(style::SPACE_SM)
            .width(Length::Fill)
            .style(style::card)
            .into()
    }

    /// `body` under the heading `title`.
    pub(super) fn section<'a>(
        title: &'a str,
        body: impl Into<Element<'a, Message>>,
    ) -> Element<'a, Message> {
        column![SectionHeader::new(title), body.into()]
            .spacing(style::SPACE_SM)
            .into()
    }

    /// One line of body text; it wraps.
    pub(super) fn line<'a>(content: String) -> Element<'a, Message> {
        text(content)
            .size(style::TEXT_BASE)
            .width(Length::Fill)
            .wrapping(text::Wrapping::WordOrGlyph)
            .into()
    }

    /// A line of secondary text that explains the control above it; it wraps.
    pub(super) fn note<'a>(content: String) -> Element<'a, Message> {
        text(content)
            .size(style::TEXT_SM)
            .style(crate::theme::secondary_text)
            .width(Length::Fill)
            .wrapping(text::Wrapping::WordOrGlyph)
            .into()
    }

    /// A line about something that needs the user's attention; it wraps.
    pub(super) fn warning<'a>(content: String) -> Element<'a, Message> {
        text(content)
            .size(style::TEXT_BASE)
            .style(text::danger)
            .width(Length::Fill)
            .wrapping(text::Wrapping::WordOrGlyph)
            .into()
    }
}
