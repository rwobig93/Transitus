//! The result window of one script run.

use iced::widget::{column, container, space};
use iced::{Element, Length};

use super::Update;
use crate::automation::panel::{RunId, ScriptsPanel};
use crate::dialogs::ModalKeys;
use crate::strings;
use crate::style;
use crate::widgets::ui::{ButtonKind, ButtonRow, WindowHeader};

/// The Close button.
pub const CLOSE_ID: &str = "script-run-close";

/// A message of a run window.
#[derive(Clone, Debug)]
pub enum Message {
    /// Escape.
    Cancel,
    Close,
}

/// One run window. It keeps only the run's id: the live record comes from the panel.
pub struct RunWindow {
    id: RunId,
}

impl RunWindow {
    pub fn new(id: RunId) -> Self {
        Self { id }
    }

    pub fn id(&self) -> RunId {
        self.id
    }

    /// The title of the run, or the app's when the run is no longer listed.
    pub fn title(&self, panel: Option<&ScriptsPanel>) -> String {
        panel.and_then(|panel| panel.run(self.id)).map_or_else(
            || strings::secondary_window_title(None),
            |run| strings::script_run_title(run.number(), &run.name),
        )
    }

    pub fn update(&mut self, message: Message) -> Update<Message> {
        match message {
            Message::Cancel | Message::Close => Update::close(),
        }
    }

    pub fn view<'a>(&'a self, panel: Option<&'a ScriptsPanel>) -> Element<'a, Message> {
        let heading = panel
            .and_then(|panel| panel.run(self.id))
            .map_or_else(String::new, |run| {
                strings::script_run_heading(run.number(), &run.name)
            });
        let page = column![
            container(WindowHeader::new(heading))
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
        ModalKeys::new("script-run")
            .with_tab_traversal()
            .cancel(Message::Cancel)
            .wrap(page.into())
    }
}
