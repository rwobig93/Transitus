//! The keyboard shortcuts window: every shortcut of [`Keymap::entries`], one card per group,
//! the action on the left and its keys on the right. It keeps no state; at most one is open,
//! and the View menu entry that opens it closes it again.
//!
//! Escape, Close and the title bar close the window.

use iced::widget::{column, container, row, text};
use iced::{Element, Length};

use crate::dialogs::ModalKeys;
use crate::keymap::{Group, Keymap, KeymapEntry};
use crate::strings;
use crate::style;
use crate::widgets::section_card::SectionCard;
use crate::widgets::ui::{ButtonKind, ButtonRow, WindowHeader};

/// A message of the keyboard shortcuts window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Message {
    Close,
}

/// The Close button.
pub const CLOSE_ID: &str = "keymaps-close";

pub struct KeymapsWindow;

impl KeymapsWindow {
    /// The window's content for `entries` ([`Keymap::entries`]).
    pub fn view<'a>(entries: &[KeymapEntry]) -> Element<'a, Message> {
        let mut cards = column![].spacing(style::SPACE_MD);
        for group in Group::ALL {
            let mut card = SectionCard::new(group.title());
            for entry in entries.iter().filter(|entry| entry.group == group) {
                card = card.push(Self::entry_row(entry));
            }
            cards = cards.push(card.into_element());
        }
        let buttons = container(
            ButtonRow::new().push(
                ButtonKind::Secondary
                    .button(strings::KEYMAPS_CLOSE)
                    .id(CLOSE_ID)
                    .on_press(Message::Close),
            ),
        )
        .padding(style::SPACE_SM)
        .width(Length::Fill)
        .style(style::bar);
        let page = column![
            container(WindowHeader::new(strings::KEYMAPS_TITLE))
                .padding(style::SPACE_SM)
                .width(Length::Fill),
            container(style::scroll(cards))
                .padding(style::SPACE_SM)
                .width(Length::Fill)
                .height(Length::Fill),
            buttons
        ]
        .height(Length::Fill);
        ModalKeys::new("keymaps")
            .with_tab_traversal()
            .cancel(Message::Close)
            .wrap(page.into())
    }

    /// The window's content for the current shortcuts.
    pub fn current<'a>() -> Element<'a, Message> {
        Self::view(&Keymap::entries())
    }

    fn entry_row<'a>(entry: &KeymapEntry) -> Element<'a, Message> {
        row![
            text(entry.action).width(Length::Fill),
            container(text(entry.keys).size(style::TEXT_SM))
                .padding([2.0, style::SPACE_SM])
                .style(style::chip),
        ]
        .spacing(style::SPACE_SM)
        .align_y(iced::Alignment::Center)
        .into()
    }
}

#[cfg(test)]
mod tests {
    use iced::keyboard::key::Named;
    use transitus_core::settings::ConnectBarChord;

    use super::*;
    use crate::credential_origin::probe::texts;
    use crate::dialogs::keys::harness::Ui;

    #[test]
    fn the_window_shows_every_group_and_every_entry() {
        let entries = Keymap::entries_with(ConnectBarChord::CtrlShift);
        let shown = texts(KeymapsWindow::view(&entries));
        assert_eq!(shown[0], strings::KEYMAPS_TITLE);
        for group in Group::ALL {
            assert!(shown.contains(&group.title().to_owned()), "{group:?}");
        }
        for entry in &entries {
            assert!(shown.contains(&entry.keys.to_owned()), "{}", entry.keys);
            assert!(shown.contains(&entry.action.to_owned()), "{}", entry.action);
        }
        assert!(shown.contains(&"Ctrl+Shift+G".to_owned()));
        assert!(!shown.contains(&"Alt+R".to_owned()));
    }

    #[test]
    fn escape_and_the_close_button_both_ask_to_close() {
        let mut ui = Ui::new(KeymapsWindow::current());
        assert_eq!(ui.tap(Named::Escape), [Message::Close]);
        drop(ui);

        let mut ui = Ui::new(KeymapsWindow::current());
        ui.focus(CLOSE_ID);
        assert_eq!(ui.tap(Named::Enter), [Message::Close]);
    }
}
