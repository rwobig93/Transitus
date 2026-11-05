//! The properties window of one script: where it lives, what it may do and what it asks for,
//! and the user's choices for it (Behaviors).
//!
//! The window shows a snapshot taken when it opened. Nothing secret is in it: a secret
//! parameter has no default, a bound one shows only the secret's name, and the SHA-256 of a
//! script without a manifest is a public fingerprint users copy into the grants file.
//!
//! The choices are edited in a [`SettingsDraft`] and written to the script settings file only
//! by Save; Close and Escape drop an unsaved draft.

use std::fmt;
use std::sync::Arc;

use iced::widget::{column, container, row, text, text_editor};
use iced::{Element, Font, Length, Task};
use transitus_core::model::{AskSetting, ScriptEntry, ScriptResultWindow};
use transitus_script::host::{AskMode, ResultWindow, StalePart};

use super::Update;
use super::draft::{SettingsDraft, SettingsStore};
use crate::automation::caps::{CapsDetails, GrantStatus, ParamSummary};
use crate::automation::panel::{Location, ScriptDetails};
use crate::dialogs::ModalKeys;
use crate::strings;
use crate::style;
use crate::widgets::key_select::key_select;
use crate::widgets::key_value_rows::KeyValueRows;
use crate::widgets::ui::{ButtonKind, ButtonRow, SectionHeader, WindowHeader};

/// The Close button.
pub const CLOSE_ID: &str = "script-properties-close";
/// The Copy SHA-256 button.
pub const COPY_ID: &str = "script-properties-copy";
/// The Save button.
pub const SAVE_ID: &str = "script-properties-save";
/// The Reset button.
pub const RESET_ID: &str = "script-properties-reset";
/// The ask mode selector.
pub const ASK_ID: &str = "script-properties-ask";
/// The result window selector.
pub const RESULT_ID: &str = "script-properties-result";
/// The Remove stale settings button.
pub const REMOVE_STALE_ID: &str = "script-properties-remove-stale";

/// A message of a properties window.
#[derive(Clone, Debug)]
pub enum Message {
    /// An action of the SHA-256 text; it is read-only, so edits are dropped.
    Edit(text_editor::Action),
    /// Copy the SHA-256 of a script without a manifest.
    CopySha256,
    Ask(AskChoice),
    ResultWindow(WindowChoice),
    /// Drop the saved choices the script no longer accepts from the draft.
    RemoveStale,
    Save,
    /// The store answered a Save of this entry.
    Saved(Result<ScriptEntry, String>),
    Reset,
    /// Escape.
    Cancel,
    Close,
}

/// A choice of the "Ask for parameters" row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AskChoice {
    Script,
    Set(AskSetting),
}

impl AskChoice {
    const ALL: [Self; 4] = [
        Self::Script,
        Self::Set(AskSetting::Missing),
        Self::Set(AskSetting::Always),
        Self::Set(AskSetting::Never),
    ];

    fn of(setting: Option<AskSetting>) -> Self {
        setting.map_or(Self::Script, Self::Set)
    }

    fn setting(self) -> Option<AskSetting> {
        match self {
            Self::Script => None,
            Self::Set(setting) => Some(setting),
        }
    }
}

impl fmt::Display for AskChoice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Script => strings::SCRIPT_PROPS_USE_SCRIPT,
            Self::Set(AskSetting::Missing) => strings::SCRIPT_PROPS_CHOOSE_ASK_MISSING,
            Self::Set(AskSetting::Always) => strings::SCRIPT_PROPS_CHOOSE_ASK_ALWAYS,
            Self::Set(AskSetting::Never) => strings::SCRIPT_PROPS_CHOOSE_ASK_NEVER,
        })
    }
}

/// A choice of the "Open result window" row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WindowChoice {
    Script,
    Set(ScriptResultWindow),
}

impl WindowChoice {
    const ALL: [Self; 3] = [
        Self::Script,
        Self::Set(ScriptResultWindow::Auto),
        Self::Set(ScriptResultWindow::Never),
    ];

    fn of(setting: Option<ScriptResultWindow>) -> Self {
        setting.map_or(Self::Script, Self::Set)
    }

    fn setting(self) -> Option<ScriptResultWindow> {
        match self {
            Self::Script => None,
            Self::Set(setting) => Some(setting),
        }
    }
}

impl fmt::Display for WindowChoice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Script => strings::SCRIPT_PROPS_USE_SCRIPT,
            Self::Set(ScriptResultWindow::Auto) => strings::SCRIPT_PROPS_CHOOSE_RESULT_AUTO,
            Self::Set(ScriptResultWindow::Never) => strings::SCRIPT_PROPS_CHOOSE_RESULT_NEVER,
        })
    }
}

/// One properties window: the details of one script as they were when it opened, and the
/// user's unsaved choices for it.
pub struct PropertiesWindow {
    script: String,
    details: ScriptDetails,
    /// The SHA-256 as selectable text; empty unless the script has no usable grant.
    sha256: text_editor::Content,
    /// The choices being edited; `None` for a script the settings file cannot name.
    draft: Option<SettingsDraft>,
    /// Where Save writes; without one nothing can be saved.
    store: Option<Arc<dyn SettingsStore>>,
    /// A Save is on its way to the store.
    saving: bool,
    /// Why the last Save failed.
    save_error: Option<String>,
}

impl PropertiesWindow {
    /// The window of library script `script`, which has `details`.
    pub fn new(script: String, details: ScriptDetails) -> Self {
        let sha256 = match &details.caps.grant {
            GrantStatus::Ungranted { sha256, .. } => text_editor::Content::with_text(sha256),
            GrantStatus::Manifest | GrantStatus::Granted => text_editor::Content::new(),
        };
        let draft = details
            .caps
            .identity
            .clone()
            .map(|identity| SettingsDraft::new(identity, details.caps.entry.clone()));
        Self {
            script,
            details,
            sha256,
            draft,
            store: None,
            saving: false,
            save_error: None,
        }
    }

    /// The same window saving the user's choices to `store`.
    #[must_use]
    pub fn with_store(mut self, store: Option<Arc<dyn SettingsStore>>) -> Self {
        self.store = store;
        self
    }

    /// The library name of the script, which identifies the window.
    pub fn script(&self) -> &str {
        &self.script
    }

    /// Takes the snapshot of `newer`; a draft with unsaved changes for the same script stays.
    pub fn refresh(&mut self, newer: Self) {
        let kept = self.draft.take().filter(|draft| {
            draft.is_dirty()
                && newer
                    .draft
                    .as_ref()
                    .is_some_and(|fresh| fresh.identity() == draft.identity())
        });
        let saving = self.saving;
        *self = newer;
        if kept.is_some() {
            self.draft = kept;
        }
        self.saving = saving;
    }

    /// Whether the choices can be edited: the script's declarations are known and the settings
    /// file can name it.
    fn editable(&self) -> bool {
        let caps = &self.details.caps;
        !caps.pending && caps.error.is_none() && self.draft.is_some() && !self.saving
    }

    /// Whether Save would write a change.
    fn can_save(&self) -> bool {
        self.editable()
            && self.store.is_some()
            && self.draft.as_ref().is_some_and(SettingsDraft::is_dirty)
    }

    /// The draft was saved as `entry`: the snapshot shows it as what runs use now.
    fn saved(&mut self, entry: ScriptEntry) {
        let caps = &mut self.details.caps;
        caps.ask = entry.ask.map_or(caps.declared_ask, AskMode::from);
        caps.result_window = entry
            .result_window
            .map_or(caps.declared_result_window, ResultWindow::from);
        caps.stale.retain(|stale| {
            entry
                .parameter(&stale.name)
                .is_some_and(|chosen| match stale.part {
                    StalePart::Parameter => !chosen.is_empty(),
                    StalePart::Default => chosen.default.is_some(),
                    StalePart::Binding => chosen.secret.is_some(),
                })
        });
        caps.entry = entry.clone();
        if let Some(draft) = &mut self.draft {
            draft.saved(entry);
        }
    }

    /// Writes the draft to the store off the UI thread; the answer comes back as
    /// [`Message::Saved`].
    fn save(&mut self) -> Task<Message> {
        if !self.can_save() {
            return Task::none();
        }
        let (Some(draft), Some(store)) = (&self.draft, &self.store) else {
            return Task::none();
        };
        let (identity, entry, store) = (draft.identity().clone(), draft.to_entry(), store.clone());
        self.saving = true;
        self.save_error = None;
        Task::perform(
            async move {
                tokio::task::spawn_blocking(move || store.save(&identity, &entry).map(|()| entry))
                    .await
                    .unwrap_or_else(|err| Err(err.to_string()))
            },
            Message::Saved,
        )
    }

    pub fn title(&self) -> String {
        strings::script_properties_title(&self.details.display_name)
    }

    fn sha256(&self) -> Option<&str> {
        match &self.details.caps.grant {
            GrantStatus::Ungranted { sha256, .. } => Some(sha256),
            GrantStatus::Manifest | GrantStatus::Granted => None,
        }
    }

    pub fn update(&mut self, message: Message) -> Update<Message> {
        match message {
            Message::Edit(action) => {
                if !action.is_edit() {
                    self.sha256.perform(action);
                }
                Update::none()
            }
            Message::CopySha256 => {
                Update::task(self.sha256().map_or_else(iced::Task::none, |sha256| {
                    iced::clipboard::write(sha256.to_owned())
                }))
            }
            Message::Ask(choice) => {
                if self.editable()
                    && !self.details.caps.parameters.is_empty()
                    && let Some(draft) = &mut self.draft
                {
                    draft.set_ask(choice.setting());
                }
                Update::none()
            }
            Message::ResultWindow(choice) => {
                if self.editable()
                    && let Some(draft) = &mut self.draft
                {
                    draft.set_result_window(choice.setting());
                }
                Update::none()
            }
            Message::RemoveStale => {
                if self.editable()
                    && let Some(draft) = &mut self.draft
                {
                    draft.remove_stale(&self.details.caps.stale);
                }
                Update::none()
            }
            Message::Save => Update::task(self.save()),
            Message::Saved(result) => {
                self.saving = false;
                match result {
                    Ok(entry) => {
                        self.saved(entry);
                        Update {
                            settings_saved: true,
                            ..Update::none()
                        }
                    }
                    Err(error) => {
                        self.save_error = Some(error);
                        Update::none()
                    }
                }
            }
            Message::Reset => {
                if !self.saving
                    && let Some(draft) = &mut self.draft
                {
                    draft.reset();
                    self.save_error = None;
                }
                Update::none()
            }
            Message::Cancel | Message::Close => Update::close(),
        }
    }

    pub fn view(&self) -> Element<'_, Message> {
        let caps = &self.details.caps;
        let mut body = column![self.overview()].spacing(style::SPACE_MD);
        body = body.push(self.permissions());
        body = body.push(self.behaviors());
        // The parameters are unknown until the manifest reads without error.
        if !caps.pending && caps.error.is_none() {
            body = body.push(Self::parameters(caps));
        }
        let dirty = self.draft.as_ref().is_some_and(SettingsDraft::is_dirty);
        let page = column![
            container(WindowHeader::new(self.details.display_name.as_str()))
                .padding(style::SPACE_SM)
                .width(Length::Fill),
            style::scroll(container(body).padding(style::SPACE_SM).width(Length::Fill))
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
        ModalKeys::new("script-properties")
            .with_tab_traversal()
            .cancel(Message::Cancel)
            .wrap(page.into())
    }

    fn overview(&self) -> Element<'_, Message> {
        let location = match self.details.location {
            Location::Library => strings::SCRIPT_PROPS_LIBRARY,
            Location::Builtin => strings::SCRIPTS_BUILTIN_HEADING,
        };
        let path = self.details.path.display().to_string();
        Self::section(
            strings::SCRIPT_PROPS_OVERVIEW,
            KeyValueRows::new()
                .push_text(
                    strings::SCRIPT_PROPS_NAME,
                    self.details.display_name.clone(),
                )
                .push_text(strings::SCRIPT_PROPS_LOCATION, location)
                .push_text(strings::SCRIPT_PROPS_PATH, path)
                .push_text(
                    strings::SCRIPT_PROPS_LANGUAGE,
                    self.details.engine.to_string(),
                ),
        )
    }

    fn permissions(&self) -> Element<'_, Message> {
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
            body = body.push(self.grant());
        }
        Self::section(strings::SCRIPT_PROPS_PERMISSIONS, body)
    }

    /// Where the permissions come from, and for a script without a manifest the SHA-256 a
    /// grant must pin.
    fn grant(&self) -> Element<'_, Message> {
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
    fn behaviors(&self) -> Element<'_, Message> {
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
    fn choice<'a, T>(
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

    fn parameters(caps: &CapsDetails) -> Element<'_, Message> {
        let mut body = column![].spacing(style::SPACE_SM);
        if caps.parameters.is_empty() {
            body = body.push(Self::line(strings::SCRIPT_PROPS_NO_PARAMETERS.to_owned()));
        }
        for parameter in &caps.parameters {
            body = body.push(Self::parameter(parameter));
        }
        Self::section(strings::SCRIPT_PROPS_PARAMETERS, body)
    }

    fn parameter(parameter: &ParamSummary) -> Element<'_, Message> {
        let required = if parameter.required {
            strings::SCRIPT_PROPS_REQUIRED
        } else {
            strings::SCRIPT_PROPS_OPTIONAL
        };
        let mut body = column![
            row![
                text(parameter.name.as_str())
                    .size(style::TEXT_BASE)
                    .font(Font::MONOSPACE),
                text(format!("{}, {required}", parameter.kind))
                    .size(style::TEXT_BASE)
                    .style(crate::theme::secondary_text),
            ]
            .spacing(style::SPACE_SM)
        ]
        .spacing(style::SPACE_XS);
        for line in [
            parameter
                .label
                .as_deref()
                .filter(|label| *label != parameter.name),
            parameter.description.as_deref(),
        ]
        .into_iter()
        .flatten()
        {
            body = body.push(Self::line(line.to_owned()));
        }
        if let Some(default) = &parameter.default {
            body = body.push(Self::line(strings::script_props_default(default)));
        }
        container(body)
            .padding(style::SPACE_SM)
            .width(Length::Fill)
            .style(style::card)
            .into()
    }

    /// `body` under the heading `title`.
    fn section<'a>(title: &'a str, body: impl Into<Element<'a, Message>>) -> Element<'a, Message> {
        column![SectionHeader::new(title), body.into()]
            .spacing(style::SPACE_SM)
            .into()
    }

    /// One line of body text; it wraps.
    fn line<'a>(content: String) -> Element<'a, Message> {
        text(content)
            .size(style::TEXT_BASE)
            .width(Length::Fill)
            .wrapping(text::Wrapping::WordOrGlyph)
            .into()
    }

    /// A line about something that needs the user's attention; it wraps.
    fn warning<'a>(content: String) -> Element<'a, Message> {
        text(content)
            .size(style::TEXT_BASE)
            .style(text::danger)
            .width(Length::Fill)
            .wrapping(text::Wrapping::WordOrGlyph)
            .into()
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::task::{Context, Poll, Waker};

    use iced::futures::StreamExt;
    use iced::keyboard::key::Named;
    use transitus_core::model::ScriptIdentity;
    use transitus_script::api::{EngineId, FormField, FormFieldType};

    use super::*;
    use crate::automation::caps::Permission;
    use crate::credential_origin::probe::texts;
    use crate::dialogs::keys::harness::Ui;
    use crate::widgets::annotated::probe::collect;
    use crate::widgets::ui::Part;

    const SHA256: &str = "9f2c0e5b1d7a4c3e8b6f0a2d4c6e8f0a1b3d5f7092a4c6e8f0b2d4f6a8c0e2f4";

    fn caps() -> CapsDetails {
        CapsDetails {
            permissions: Vec::new(),
            extras: Vec::new(),
            parameters: Vec::new(),
            ask: AskMode::Missing,
            result_window: ResultWindow::Never,
            declared_ask: AskMode::Missing,
            declared_result_window: ResultWindow::Never,
            identity: None,
            stale: Vec::new(),
            entry: ScriptEntry::default(),
            settings_problem: None,
            grant: GrantStatus::Manifest,
            error: None,
            pending: false,
        }
    }

    fn window_of(caps: CapsDetails) -> PropertiesWindow {
        PropertiesWindow::new(
            "backup.lua".to_owned(),
            ScriptDetails {
                display_name: "backup.lua".to_owned(),
                location: Location::Library,
                path: PathBuf::from("scripts").join("backup.lua"),
                engine: EngineId::Lua,
                caps,
            },
        )
    }

    fn parameter(name: &str, kind: &'static str) -> ParamSummary {
        ParamSummary {
            name: name.to_owned(),
            label: None,
            kind,
            required: false,
            default: None,
            declared_default: None,
            description: None,
            field: FormField {
                name: name.to_owned(),
                field_type: FormFieldType::String,
                label: None,
                description: None,
                default: None,
                required: None,
                choices: None,
                min: None,
                max: None,
                pattern: None,
                max_length: None,
                multiline: None,
            },
        }
    }

    fn shown(window: &PropertiesWindow) -> Vec<String> {
        texts(window.view())
    }

    fn has(texts: &[String], expected: &str) -> bool {
        texts.iter().any(|text| text == expected)
    }

    fn sections(window: &PropertiesWindow) -> Vec<String> {
        collect::<Part, _>(window.view())
            .into_iter()
            .filter_map(|part| match part {
                Part::SectionTitle(title) => Some(title),
                _ => None,
            })
            .collect()
    }

    fn clipboard_writes(task: iced::Task<Message>) -> Vec<String> {
        let Some(mut stream) = iced_runtime::task::into_stream(task) else {
            return Vec::new();
        };
        let mut context = Context::from_waker(Waker::noop());
        let mut found = Vec::new();
        loop {
            let next = std::pin::pin!(stream.next());
            match std::future::Future::poll(next, &mut context) {
                Poll::Ready(Some(iced_runtime::Action::Clipboard(
                    iced_runtime::clipboard::Action::Write { contents, .. },
                ))) => found.push(contents),
                Poll::Ready(Some(_)) => {}
                Poll::Ready(None) | Poll::Pending => return found,
            }
        }
    }

    #[test]
    fn the_properties_say_whether_the_script_opens_its_result_window() {
        for window in [ResultWindow::Auto, ResultWindow::Never] {
            let texts = shown(&window_of(CapsDetails {
                result_window: window,
                declared_result_window: ResultWindow::Never,
                ..caps()
            }));

            let in_use = strings::script_props_in_use(strings::script_props_result_window(window));
            assert!(has(&texts, &in_use), "{window:?}: {texts:?}");
            assert!(
                has(
                    &texts,
                    &strings::script_props_declared(strings::script_props_result_window(
                        ResultWindow::Never
                    ))
                ),
                "{texts:?}"
            );
        }
    }

    #[test]
    fn the_sections_come_in_order_and_a_script_that_asks_for_a_lot_says_so() {
        let window = window_of(CapsDetails {
            permissions: vec![
                Permission {
                    name: "tabs:any".to_owned(),
                    hint: Some("can act on any tab"),
                },
                Permission {
                    name: "sessions:read".to_owned(),
                    hint: None,
                },
            ],
            extras: vec![(strings::SCRIPTS_ALSO_EXEC, 2)],
            ..caps()
        });

        assert_eq!(
            sections(&window),
            ["Overview", "Permissions", "Behaviors", "Parameters"]
        );
        let texts = shown(&window);
        for expected in [
            "tabs:any",
            "- can act on any tab",
            "sessions:read",
            "Also runs programs: 2",
            strings::SCRIPT_PROPS_OWN_MANIFEST,
            strings::SCRIPT_PROPS_NO_PARAMETERS,
            "Lua",
        ] {
            assert!(has(&texts, expected), "{expected}: {texts:?}");
        }
        assert!(!has(&texts, strings::SCRIPTS_NO_API));
    }

    #[test]
    fn a_script_without_scopes_says_it_asks_for_no_api_access() {
        let texts = shown(&window_of(caps()));
        assert!(has(&texts, strings::SCRIPTS_NO_API), "{texts:?}");
    }

    #[test]
    fn a_built_in_script_is_shown_without_its_prefix_and_labelled() {
        let mut window = window_of(caps());
        window.details.display_name = "tools/ping.lua".to_owned();
        window.details.location = Location::Builtin;

        let texts = shown(&window);

        assert!(has(&texts, strings::SCRIPTS_BUILTIN_HEADING));
        assert!(has(&texts, "tools/ping.lua"));
        assert!(
            !texts.iter().any(|text| text.contains("builtin:")),
            "{texts:?}"
        );
        assert_eq!(
            window.title(),
            strings::script_properties_title("tools/ping.lua")
        );
    }

    #[test]
    fn a_pending_manifest_shows_only_the_reading_note() {
        let window = window_of(CapsDetails {
            pending: true,
            ..caps()
        });

        let texts = shown(&window);

        assert!(has(&texts, strings::SCRIPTS_CAPS_READING));
        assert!(!has(&texts, strings::SCRIPTS_NO_API), "{texts:?}");
        assert!(!has(&texts, strings::SCRIPT_PROPS_OWN_MANIFEST));
        assert_eq!(sections(&window), ["Overview", "Permissions", "Behaviors"]);
    }

    #[test]
    fn a_manifest_error_reaches_the_window_as_the_permissions_text() {
        let window = window_of(CapsDetails {
            error: Some("unknown key `apy`".to_owned()),
            ..caps()
        });

        let texts = shown(&window);

        assert!(
            has(
                &texts,
                &strings::scripts_manifest_error("unknown key `apy`")
            ),
            "{texts:?}"
        );
        assert!(!has(&texts, strings::SCRIPTS_NO_API));
        assert_eq!(sections(&window), ["Overview", "Permissions", "Behaviors"]);
    }

    #[test]
    fn parameters_are_listed_with_their_type_default_and_ask_mode() {
        let window = window_of(CapsDetails {
            ask: AskMode::Always,
            parameters: vec![
                ParamSummary {
                    required: true,
                    description: Some("Where to look".to_owned()),
                    ..parameter("folder", "text")
                },
                ParamSummary {
                    default: Some("safe".to_owned()),
                    label: Some("Mode".to_owned()),
                    ..parameter("mode", "one choice")
                },
                ParamSummary {
                    required: true,
                    ..parameter("token", "secret")
                },
            ],
            ..caps()
        });

        let texts = shown(&window);

        let in_use = strings::script_props_in_use(strings::SCRIPT_PROPS_ASK_ALWAYS);
        for expected in [
            in_use.as_str(),
            "folder",
            "text, required",
            "Where to look",
            "mode",
            "one choice, optional",
            "Mode",
            "Default: safe",
            "secret, required",
        ] {
            assert!(has(&texts, expected), "{expected}: {texts:?}");
        }
        assert_eq!(
            texts
                .iter()
                .filter(|text| text.starts_with("Default:"))
                .count(),
            1,
            "only the parameter with a default shows one"
        );
        assert!(!has(&texts, strings::SCRIPT_PROPS_NO_PARAMETERS));
        assert!(!has(&texts, strings::SCRIPT_PROPS_ASK_NOTHING));
    }

    // ---- Behaviors and the draft ------------------------------------------------------------

    /// Records every entry saved, and fails each save while `fail` is set.
    #[derive(Default)]
    struct RecordingStore {
        saved: std::sync::Mutex<Vec<(ScriptIdentity, ScriptEntry)>>,
        fail: bool,
    }

    impl SettingsStore for RecordingStore {
        fn save(&self, identity: &ScriptIdentity, entry: &ScriptEntry) -> Result<(), String> {
            if self.fail {
                return Err("the settings file is invalid".to_owned());
            }
            self.saved
                .lock()
                .expect("lock")
                .push((identity.clone(), entry.clone()));
            Ok(())
        }
    }

    impl RecordingStore {
        fn writes(&self) -> usize {
            self.saved.lock().expect("lock").len()
        }
    }

    fn identity() -> ScriptIdentity {
        ScriptIdentity::parse("backup.lua").expect("identity")
    }

    /// A script with one parameter that the settings file names, saving to `store`.
    fn editable(store: &Arc<RecordingStore>) -> PropertiesWindow {
        let store: Arc<dyn SettingsStore> = store.clone();
        window_of(CapsDetails {
            identity: Some(identity()),
            parameters: vec![parameter("folder", "text")],
            ..caps()
        })
        .with_store(Some(store))
    }

    fn entry(window: &PropertiesWindow) -> ScriptEntry {
        window.draft.as_ref().expect("a draft").to_entry()
    }

    /// Runs `task` to its end on the test's runtime and returns what it published.
    async fn run(task: Task<Message>) -> Vec<Message> {
        let Some(stream) = iced_runtime::task::into_stream(task) else {
            return Vec::new();
        };
        stream
            .filter_map(|action| async move {
                match action {
                    iced_runtime::Action::Output(message) => Some(message),
                    _ => None,
                }
            })
            .collect()
            .await
    }

    #[test]
    fn an_ask_override_marks_the_draft_dirty_and_use_script_setting_clears_it() {
        let store = Arc::new(RecordingStore::default());
        let mut window = editable(&store);
        assert!(!window.can_save(), "Save is off while nothing changed");

        let _ = window.update(Message::Ask(AskChoice::Set(AskSetting::Always)));
        assert!(window.can_save());
        assert_eq!(entry(&window).ask, Some(AskSetting::Always));

        let _ = window.update(Message::Ask(AskChoice::Script));
        assert!(!window.can_save());
        assert_eq!(entry(&window).ask, None);

        let _ = window.update(Message::ResultWindow(WindowChoice::Set(
            ScriptResultWindow::Auto,
        )));
        assert_eq!(entry(&window).result_window, Some(ScriptResultWindow::Auto));
    }

    #[test]
    fn reset_restores_the_loaded_entry() {
        let store = Arc::new(RecordingStore::default());
        let loaded = ScriptEntry {
            result_window: Some(ScriptResultWindow::Auto),
            ..ScriptEntry::default()
        };
        let store_dyn: Arc<dyn SettingsStore> = store.clone();
        let mut window = window_of(CapsDetails {
            identity: Some(identity()),
            entry: loaded.clone(),
            ..caps()
        })
        .with_store(Some(store_dyn));

        let _ = window.update(Message::ResultWindow(WindowChoice::Script));
        assert!(window.can_save());
        let _ = window.update(Message::Reset);

        assert_eq!(entry(&window), loaded);
        assert!(!window.can_save());
    }

    #[test]
    fn close_and_escape_with_a_dirty_draft_close_without_writing() {
        let store = Arc::new(RecordingStore::default());
        for message in [Message::Close, Message::Cancel] {
            let mut window = editable(&store);
            let _ = window.update(Message::Ask(AskChoice::Set(AskSetting::Never)));

            let update = window.update(message);

            assert!(update.closed && !update.settings_saved);
        }
        assert_eq!(store.writes(), 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn save_writes_the_draft_once_and_shows_it_as_in_use() {
        let store = Arc::new(RecordingStore::default());
        let mut window = editable(&store);
        let _ = window.update(Message::Ask(AskChoice::Set(AskSetting::Always)));

        let save = window.update(Message::Save);
        assert!(!save.closed);
        assert!(!window.can_save(), "no second Save while one is on its way");
        assert!(run(window.update(Message::Save).task).await.is_empty());
        let answers = run(save.task).await;

        assert_eq!(store.writes(), 1);
        assert_eq!(
            store.saved.lock().expect("lock")[0],
            (
                identity(),
                ScriptEntry {
                    ask: Some(AskSetting::Always),
                    ..ScriptEntry::default()
                }
            )
        );
        let [Message::Saved(Ok(_))] = &answers[..] else {
            panic!("{answers:?}");
        };
        let saved = window.update(answers.into_iter().next().expect("answer"));
        assert!(saved.settings_saved && !saved.closed);
        assert!(!window.can_save(), "the saved draft is clean");
        assert_eq!(window.details.caps.ask, AskMode::Always);
        assert!(has(
            &shown(&window),
            &strings::script_props_in_use(strings::SCRIPT_PROPS_ASK_ALWAYS)
        ));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_failed_save_shows_the_error_and_keeps_the_window_and_the_draft() {
        let store = Arc::new(RecordingStore {
            fail: true,
            ..RecordingStore::default()
        });
        let mut window = editable(&store);
        let _ = window.update(Message::Ask(AskChoice::Set(AskSetting::Never)));

        let answers = run(window.update(Message::Save).task).await;
        let mut closed = false;
        for answer in answers {
            closed |= window.update(answer).closed;
        }

        assert!(!closed);
        assert!(window.can_save(), "the draft is still there to save again");
        assert!(has(
            &shown(&window),
            &strings::script_props_save_failed("the settings file is invalid")
        ));
    }

    #[test]
    fn unknown_declarations_or_no_identity_turn_the_controls_off() {
        let store = Arc::new(RecordingStore::default());
        for caps in [
            CapsDetails {
                pending: true,
                identity: Some(identity()),
                ..caps()
            },
            CapsDetails {
                error: Some("bad manifest".to_owned()),
                identity: Some(identity()),
                ..caps()
            },
            CapsDetails {
                parameters: vec![parameter("folder", "text")],
                ..caps()
            },
        ] {
            let store_dyn: Arc<dyn SettingsStore> = store.clone();
            let mut window = window_of(caps).with_store(Some(store_dyn));
            let _ = window.update(Message::ResultWindow(WindowChoice::Set(
                ScriptResultWindow::Auto,
            )));
            let _ = window.update(Message::Save);

            assert!(!window.can_save());
            let mut ui = Ui::new(window.view());
            let focusable: Vec<_> = ui.focusables().into_iter().map(|(id, _)| id).collect();
            for id in [ASK_ID, RESULT_ID, SAVE_ID] {
                assert!(
                    !focusable.contains(&Some(Ui::<Message>::named(id))),
                    "{id} is off: {focusable:?}"
                );
            }
        }
        assert_eq!(store.writes(), 0, "the store is untouched");
        let texts = shown(&window_of(CapsDetails {
            parameters: vec![parameter("folder", "text")],
            ..caps()
        }));
        assert!(has(&texts, strings::SCRIPT_PROPS_NO_IDENTITY), "{texts:?}");
    }

    #[test]
    fn a_script_without_parameters_keeps_the_ask_row_off_with_a_note() {
        let store = Arc::new(RecordingStore::default());
        let store_dyn: Arc<dyn SettingsStore> = store.clone();
        let mut window = window_of(CapsDetails {
            identity: Some(identity()),
            ..caps()
        })
        .with_store(Some(store_dyn));

        let _ = window.update(Message::Ask(AskChoice::Set(AskSetting::Always)));

        assert!(!window.can_save(), "there is nothing to ask for");
        assert!(has(&shown(&window), strings::SCRIPT_PROPS_ASK_NOTHING));
        let mut ui = Ui::new(window.view());
        let focusable: Vec<_> = ui.focusables().into_iter().map(|(id, _)| id).collect();
        assert!(!focusable.contains(&Some(Ui::<Message>::named(ASK_ID))));
        assert!(focusable.contains(&Some(Ui::<Message>::named(RESULT_ID))));
    }

    #[test]
    fn stale_choices_and_a_bad_settings_file_are_warned_about_and_can_be_removed() {
        use transitus_core::model::DefaultValue;
        use transitus_script::host::StaleOverride;

        let store = Arc::new(RecordingStore::default());
        let mut loaded = ScriptEntry::default();
        loaded.parameter_mut("ghost").default = Some(DefaultValue::Integer(3));
        loaded.parameter_mut("folder").default = Some(DefaultValue::Text("/srv".into()));
        let store_dyn: Arc<dyn SettingsStore> = store.clone();
        let mut window = window_of(CapsDetails {
            identity: Some(identity()),
            parameters: vec![parameter("folder", "text")],
            entry: loaded,
            stale: vec![StaleOverride {
                name: "ghost".to_owned(),
                reason: "the script no longer declares this parameter".to_owned(),
                part: StalePart::Parameter,
            }],
            settings_problem: Some("it is not UTF-8 text".to_owned()),
            ..caps()
        })
        .with_store(Some(store_dyn));

        let texts = shown(&window);
        assert!(has(
            &texts,
            &strings::script_props_stale("ghost", "the script no longer declares this parameter")
        ));
        assert!(has(
            &texts,
            &strings::script_props_settings_problem("it is not UTF-8 text")
        ));
        let pressed = {
            let mut ui = Ui::new(window.view());
            ui.focus(REMOVE_STALE_ID);
            ui.tap(Named::Enter)
        };
        assert!(
            matches!(&pressed[..], [Message::RemoveStale]),
            "{pressed:?}"
        );
        let _ = window.update(Message::RemoveStale);

        let names: Vec<_> = entry(&window)
            .parameters
            .into_iter()
            .map(|param| param.name)
            .collect();
        assert_eq!(names, ["folder"]);
        assert!(window.can_save());
    }

    #[test]
    fn the_ask_and_result_window_lines_are_only_in_behaviors() {
        let window = window_of(CapsDetails {
            parameters: vec![parameter("folder", "text")],
            ..caps()
        });

        let texts = shown(&window);
        let parameters_at = texts
            .iter()
            .position(|text| text == strings::SCRIPT_PROPS_PARAMETERS)
            .expect("the Parameters section");
        let behaviors_at = texts
            .iter()
            .position(|text| text == strings::SCRIPT_PROPS_BEHAVIORS)
            .expect("the Behaviors section");
        let mentions = |text: &String| {
            [
                strings::SCRIPT_PROPS_ASK_MISSING,
                strings::script_props_result_window(ResultWindow::Never),
            ]
            .iter()
            .any(|line| text.contains(line))
        };

        assert!(behaviors_at < parameters_at);
        assert!(!texts[parameters_at..].iter().any(mentions), "{texts:?}");
        assert!(texts[behaviors_at..parameters_at].iter().any(mentions));
        assert!(!texts[..behaviors_at].iter().any(mentions));
    }

    #[test]
    fn tab_reaches_the_selectors_and_enter_on_save_saves() {
        let store = Arc::new(RecordingStore::default());
        let mut window = editable(&store);
        let _ = window.update(Message::Ask(AskChoice::Set(AskSetting::Always)));

        let mut ui = Ui::new(window.view());
        let mut reached = Vec::new();
        for _ in 0..12 {
            ui.tab();
            reached.extend(ui.focused());
        }
        for id in [ASK_ID, RESULT_ID, SAVE_ID] {
            assert!(
                reached.contains(&Ui::<Message>::named(id)),
                "{id}: {reached:?}"
            );
        }
        ui.focus(SAVE_ID);
        let pressed = ui.tap(Named::Enter);
        assert!(matches!(&pressed[..], [Message::Save]), "{pressed:?}");
    }

    #[test]
    fn a_new_snapshot_keeps_an_unsaved_draft() {
        let store = Arc::new(RecordingStore::default());
        let mut window = editable(&store);
        let _ = window.update(Message::Ask(AskChoice::Set(AskSetting::Never)));

        window.refresh(editable(&store));

        assert_eq!(entry(&window).ask, Some(AskSetting::Never));
    }

    #[test]
    fn an_ungranted_script_shows_its_hash_and_copy_puts_exactly_the_hash_on_the_clipboard() {
        let mut window = window_of(CapsDetails {
            grant: GrantStatus::Ungranted {
                problem: Some(strings::SCRIPTS_GRANT_VOID.to_owned()),
                sha256: SHA256.to_owned(),
            },
            ..caps()
        });

        let texts = shown(&window);
        assert!(has(&texts, strings::SCRIPTS_GRANT_VOID));
        assert!(has(&texts, strings::SCRIPT_PROPS_NO_MANIFEST));
        assert_eq!(window.sha256.text().trim_end(), SHA256);

        let copy = window.update(Message::CopySha256);
        assert!(!copy.closed);
        assert_eq!(clipboard_writes(copy.task), [SHA256]);

        let edit = text_editor::Action::Edit(text_editor::Edit::Insert('x'));
        assert!(!window.update(Message::Edit(edit)).closed);
        assert_eq!(
            window.sha256.text().trim_end(),
            SHA256,
            "the hash is read-only"
        );
    }

    #[test]
    fn a_script_with_a_manifest_or_a_grant_has_no_hash_to_copy() {
        for grant in [GrantStatus::Manifest, GrantStatus::Granted] {
            let mut window = window_of(CapsDetails { grant, ..caps() });
            assert_eq!(window.sha256(), None);
            assert!(clipboard_writes(window.update(Message::CopySha256).task).is_empty());
            assert!(window.sha256.text().trim().is_empty());
        }
    }

    #[test]
    fn close_and_escape_close_the_window() {
        let mut window = window_of(caps());
        assert!(window.update(Message::Close).closed);
        assert!(window.update(Message::Cancel).closed);

        let mut ui = Ui::new(window.view());
        assert!(matches!(&ui.tap(Named::Escape)[..], [Message::Cancel]));
        ui.focus(CLOSE_ID);
        assert!(matches!(&ui.tap(Named::Enter)[..], [Message::Close]));
    }
}
