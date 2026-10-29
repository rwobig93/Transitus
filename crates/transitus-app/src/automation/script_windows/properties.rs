//! The properties window of one script.

use iced::widget::{column, container, space};
use iced::{Element, Length};

use super::Update;
use crate::automation::panel::ScriptDetails;
use crate::dialogs::ModalKeys;
use crate::strings;
use crate::style;
use crate::widgets::ui::{ButtonKind, ButtonRow, WindowHeader};

/// The Close button.
pub const CLOSE_ID: &str = "script-properties-close";

/// A message of a properties window.
#[derive(Clone, Debug)]
pub enum Message {
    /// Escape.
    Cancel,
    Close,
}

/// One properties window: the details of one script as they were when it opened.
pub struct PropertiesWindow {
    script: String,
    details: ScriptDetails,
}

impl PropertiesWindow {
    /// The window of library script `script`, which has `details`.
    pub fn new(script: String, details: ScriptDetails) -> Self {
        Self { script, details }
    }

    /// The library name of the script, which identifies the window.
    pub fn script(&self) -> &str {
        &self.script
    }

    /// Takes the snapshot of `newer`.
    pub fn refresh(&mut self, newer: Self) {
        self.details = newer.details;
    }

    pub fn title(&self) -> String {
        strings::script_properties_title(&self.details.display_name)
    }

    pub fn update(&mut self, message: Message) -> Update<Message> {
        match message {
            Message::Cancel | Message::Close => Update::close(),
        }
    }

    pub fn view(&self) -> Element<'_, Message> {
        let page = column![
            container(WindowHeader::new(self.details.display_name.as_str()))
                .padding(style::SPACE_SM)
                .width(Length::Fill),
            space::vertical(),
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
}
