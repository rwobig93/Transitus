//! The properties window of one script: where it lives, what it may do and what it asks for.
//!
//! The window shows a snapshot taken when it opened. Nothing secret is in it: a secret
//! parameter has no default, and the SHA-256 of a script without a manifest is a public
//! fingerprint users copy into the grants file.

use iced::widget::{column, container, row, text, text_editor};
use iced::{Element, Font, Length};

use super::Update;
use crate::automation::caps::{CapsDetails, GrantStatus, ParamSummary};
use crate::automation::panel::{Location, ScriptDetails};
use crate::dialogs::ModalKeys;
use crate::strings;
use crate::style;
use crate::widgets::key_value_rows::KeyValueRows;
use crate::widgets::ui::{ButtonKind, ButtonRow, SectionHeader, WindowHeader};

/// The Close button.
pub const CLOSE_ID: &str = "script-properties-close";
/// The Copy SHA-256 button.
pub const COPY_ID: &str = "script-properties-copy";

/// A message of a properties window.
#[derive(Clone, Debug)]
pub enum Message {
    /// An action of the SHA-256 text; it is read-only, so edits are dropped.
    Edit(text_editor::Action),
    /// Copy the SHA-256 of a script without a manifest.
    CopySha256,
    /// Escape.
    Cancel,
    Close,
}

/// One properties window: the details of one script as they were when it opened.
pub struct PropertiesWindow {
    script: String,
    details: ScriptDetails,
    /// The SHA-256 as selectable text; empty unless the script has no usable grant.
    sha256: text_editor::Content,
}

impl PropertiesWindow {
    /// The window of library script `script`, which has `details`.
    pub fn new(script: String, details: ScriptDetails) -> Self {
        let sha256 = match &details.caps.grant {
            GrantStatus::Ungranted { sha256, .. } => text_editor::Content::with_text(sha256),
            GrantStatus::Manifest | GrantStatus::Granted => text_editor::Content::new(),
        };
        Self {
            script,
            details,
            sha256,
        }
    }

    /// The library name of the script, which identifies the window.
    pub fn script(&self) -> &str {
        &self.script
    }

    /// Takes the snapshot of `newer`.
    pub fn refresh(&mut self, newer: Self) {
        *self = newer;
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
            Message::CopySha256 => Update {
                task: self.sha256().map_or_else(iced::Task::none, |sha256| {
                    iced::clipboard::write(sha256.to_owned())
                }),
                closed: false,
            },
            Message::Cancel | Message::Close => Update::close(),
        }
    }

    pub fn view(&self) -> Element<'_, Message> {
        let caps = &self.details.caps;
        let mut body = column![self.overview()].spacing(style::SPACE_MD);
        body = body.push(self.permissions());
        // The parameters are unknown until the manifest reads without error.
        if !caps.pending && caps.error.is_none() {
            body = body.push(Self::parameters(caps));
        }
        let page = column![
            container(WindowHeader::new(self.details.display_name.as_str()))
                .padding(style::SPACE_SM)
                .width(Length::Fill),
            style::scroll(container(body).padding(style::SPACE_SM).width(Length::Fill))
                .height(Length::Fill),
            container(
                ButtonRow::new().push(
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

    fn parameters(caps: &CapsDetails) -> Element<'_, Message> {
        let mut body = column![].spacing(style::SPACE_SM);
        if caps.parameters.is_empty() {
            body = body.push(Self::line(strings::SCRIPT_PROPS_NO_PARAMETERS.to_owned()));
        } else {
            body = body.push(Self::line(strings::script_props_ask(caps.ask).to_owned()));
            for parameter in &caps.parameters {
                body = body.push(Self::parameter(parameter));
            }
        }
        body = body.push(Self::line(
            strings::script_props_result_window(caps.result_window).to_owned(),
        ));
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
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::task::{Context, Poll, Waker};

    use iced::futures::StreamExt;
    use iced::keyboard::key::Named;
    use transitus_script::api::{EngineId, FormField, FormFieldType};
    use transitus_script::host::{AskMode, ResultWindow};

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
                ..caps()
            }));

            assert!(
                has(&texts, strings::script_props_result_window(window)),
                "{window:?}: {texts:?}"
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

        assert_eq!(sections(&window), ["Overview", "Permissions", "Parameters"]);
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
        assert_eq!(sections(&window), ["Overview", "Permissions"]);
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
        assert_eq!(sections(&window), ["Overview", "Permissions"]);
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

        for expected in [
            strings::SCRIPT_PROPS_ASK_ALWAYS,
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
