//! The session log file name help window: common formats, each with the name it gives a sample
//! session and a copy button, the tokens a format can use (from [`LogToken::ALL`], the table
//! the name resolver itself uses) and how names are formed. It keeps no state; at most one is
//! open.
//!
//! Escape, Close and the title bar close the window.

use std::time::{Duration, SystemTime};

use iced::widget::{column, container, row, text};
use iced::{Element, Length};
use transitus_term::session_log::{
    DEFAULT_FILENAME_TEMPLATE, LogToken, SessionMetadata, resolve_file_name,
};

use crate::dialogs::ModalKeys;
use crate::strings;
use crate::style;
use crate::theme::secondary_text;
use crate::widgets::icon::Icon;
use crate::widgets::named_button::named_icon;
use crate::widgets::section_card::SectionCard;
use crate::widgets::ui::{ButtonKind, ButtonRow, WindowHeader};

/// A message of the help window.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Message {
    /// A copy button: puts this format on the clipboard.
    Copy(String),
    Close,
}

/// The Close button.
pub const CLOSE_ID: &str = "log-format-help-close";

/// The formats the window offers, the default first.
pub const EXAMPLES: [&str; 8] = [
    DEFAULT_FILENAME_TEMPLATE,
    "{session}.log",
    "{date}_{session}_{user}.log",
    "{host}_{port}_{date}.log",
    "{session}_{date}_{time}.log",
    "{host}_{session}_{date}_{time}.log",
    "{protocol}_{session}_{date}.log",
    "{folder}_{session}_{date}.log",
];

/// The instant the examples are resolved at: 2023-11-14 22:13:20 UTC.
const SAMPLE_SECONDS: u64 = 1_700_000_000;

/// Width of the format and token columns.
const NAME_WIDTH: f32 = 300.0;

pub struct LogFormatHelp;

impl LogFormatHelp {
    /// The name `template` gives the sample session at the sample instant.
    pub fn example(template: &str) -> Option<String> {
        let when = SystemTime::UNIX_EPOCH + Duration::from_secs(SAMPLE_SECONDS);
        resolve_file_name(template, &SessionMetadata::sample(), when).ok()
    }

    pub fn view<'a>() -> Element<'a, Message> {
        let mut formats = SectionCard::new(strings::LOG_FORMAT_HELP_EXAMPLES).push(
            text(strings::LOG_FORMAT_HELP_SAMPLE)
                .size(style::TEXT_SM)
                .style(secondary_text),
        );
        for template in EXAMPLES {
            formats = formats.push(Self::example_row(template));
        }
        let mut tokens = SectionCard::new(strings::LOG_FORMAT_HELP_TOKENS);
        for token in LogToken::ALL {
            tokens = tokens.push(
                row![
                    text(format!("{{{}}}", token.name())).width(NAME_WIDTH),
                    text(token.description())
                        .style(secondary_text)
                        .width(Length::Fill),
                ]
                .spacing(style::SPACE_SM),
            );
        }
        let mut notes = SectionCard::new(strings::LOG_FORMAT_HELP_NOTES);
        for note in strings::LOG_FORMAT_HELP_NOTE_LINES {
            notes = notes.push(text(note).size(style::TEXT_SM));
        }
        let body = column![
            formats.into_element(),
            tokens.into_element(),
            notes.into_element()
        ]
        .spacing(style::SPACE_MD);
        let buttons = container(
            ButtonRow::new().push(
                ButtonKind::Secondary
                    .button(strings::LOG_FORMAT_HELP_CLOSE)
                    .id(CLOSE_ID)
                    .on_press(Message::Close),
            ),
        )
        .padding(style::SPACE_SM)
        .width(Length::Fill)
        .style(style::bar);
        let page = column![
            container(WindowHeader::new(strings::LOG_FORMAT_HELP_TITLE))
                .padding(style::SPACE_SM)
                .width(Length::Fill),
            container(style::scroll_form(body))
                .padding(style::SPACE_SM)
                .width(Length::Fill)
                .height(Length::Fill),
            buttons
        ]
        .height(Length::Fill);
        ModalKeys::new("log-format-help")
            .with_tab_traversal()
            .cancel(Message::Close)
            .wrap(page.into())
    }

    /// One format: its text (marked when it is the default), the sample name and the copy
    /// button.
    fn example_row<'a>(template: &'static str) -> Element<'a, Message> {
        let mut format = column![text(template)];
        if template == DEFAULT_FILENAME_TEMPLATE {
            format = format.push(
                text(strings::LOG_FORMAT_HELP_DEFAULT)
                    .size(style::TEXT_SM)
                    .style(secondary_text),
            );
        }
        row![
            format.width(NAME_WIDTH),
            text(Self::example(template).unwrap_or_default())
                .style(secondary_text)
                .width(Length::Fill),
            named_icon(
                Icon::Copy,
                strings::LOG_FORMAT_HELP_COPY,
                Some(Message::Copy(template.to_owned()))
            ),
        ]
        .spacing(style::SPACE_SM)
        .align_y(iced::Alignment::Center)
        .into()
    }
}

#[cfg(test)]
mod tests {
    use iced::keyboard::key::Named;
    use transitus_term::session_log::validate_template;

    use super::*;
    use crate::credential_origin::probe::texts;
    use crate::dialogs::keys::harness::Ui;

    #[test]
    fn every_example_is_valid_and_names_the_sample_session() {
        for template in EXAMPLES {
            assert!(validate_template(template).is_ok(), "{template}");
            let name = LogFormatHelp::example(template).expect(template);
            assert!(
                name.ends_with(".log") && !name.contains(['/', '\\']),
                "{name}"
            );
        }
        assert_eq!(
            LogFormatHelp::example("{date}_{session}.log").as_deref(),
            Some("2023-11-14_core-sw1.log")
        );
        assert_eq!(
            LogFormatHelp::example("{host}_{port}_{date}.log").as_deref(),
            Some("10.0.0.1_22_2023-11-14.log")
        );
        assert_eq!(
            LogFormatHelp::example("{date}_{session}_{user}.log").as_deref(),
            Some("2023-11-14_core-sw1_admin.log")
        );
        assert_eq!(
            LogFormatHelp::example("{folder}_{session}_{date}.log").as_deref(),
            Some("Lab_core-sw1_2023-11-14.log")
        );
        assert_eq!(
            EXAMPLES
                .iter()
                .filter(|t| **t == DEFAULT_FILENAME_TEMPLATE)
                .count(),
            1
        );
    }

    #[test]
    fn the_window_lists_the_formats_their_examples_and_every_token() {
        let shown = texts(LogFormatHelp::view());
        assert_eq!(shown[0], strings::LOG_FORMAT_HELP_TITLE);
        for template in EXAMPLES {
            assert!(shown.contains(&template.to_owned()), "{template}");
            let example = LogFormatHelp::example(template).expect(template);
            assert!(shown.contains(&example), "{example}");
        }
        assert!(shown.contains(&strings::LOG_FORMAT_HELP_DEFAULT.to_owned()));
        for token in LogToken::ALL {
            assert!(
                shown.contains(&format!("{{{}}}", token.name())),
                "{token:?}"
            );
            assert!(shown.contains(&token.description().to_owned()), "{token:?}");
        }
        assert!(shown.contains(&"{user}".to_owned()) && shown.contains(&"{port}".to_owned()));
    }

    #[test]
    fn a_copy_button_sends_exactly_its_format_and_escape_closes() {
        let mut ui = Ui::new(LogFormatHelp::view());
        assert_eq!(ui.tap(Named::Escape), [Message::Close]);
        drop(ui);

        // Tab goes through the copy buttons in list order, then Close.
        let mut ui = Ui::new(LogFormatHelp::view());
        assert!(ui.tap(Named::Tab).is_empty());
        assert_eq!(
            ui.tap(Named::Enter),
            [Message::Copy(DEFAULT_FILENAME_TEMPLATE.to_owned())]
        );
        assert!(ui.tap(Named::Tab).is_empty());
        assert_eq!(
            ui.tap(Named::Enter),
            [Message::Copy("{session}.log".to_owned())]
        );
        drop(ui);

        let mut ui = Ui::new(LogFormatHelp::view());
        ui.focus(CLOSE_ID);
        assert_eq!(ui.tap(Named::Enter), [Message::Close]);
    }
}
