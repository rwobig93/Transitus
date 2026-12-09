//! The keyboard shortcuts window: every shortcut of [`Keymap::entries`], one card per group,
//! the action on the left and its keys on the right. It keeps no state; at most one is open,
//! and the View menu entry that opens it closes it again.
//!
//! Escape, Close and the title bar close the window.

use iced::widget::{column, container, row, text};
use iced::{Element, Length, Task};

use crate::dialogs::ModalKeys;
use crate::keymap::{Group, Keymap, KeymapEntry};
use crate::strings;
use crate::style;
use crate::widgets::field_filter::{FieldFilter, search_bar};
use crate::widgets::section_card::SectionCard;
use crate::widgets::ui::{ButtonKind, ButtonRow, WindowHeader};

/// A message of the keyboard shortcuts window.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Message {
    Close,
    SearchChanged(String),
    SearchCleared,
}

/// The Close button.
pub const CLOSE_ID: &str = "keymaps-close";

/// The search field.
pub const SEARCH_ID: &str = "keymaps-search";

/// Focuses the search field once the window's first frame exists.
pub fn focus_search<T: Send + 'static>() -> Task<T> {
    Task::future(async {}).then(|()| iced::widget::operation::focus(SEARCH_ID))
}

pub struct KeymapsWindow;

impl KeymapsWindow {
    /// The window's content for `entries` ([`Keymap::entries`]) that pass `filter`.
    pub fn view<'a>(entries: &[KeymapEntry], filter: &FieldFilter) -> Element<'a, Message> {
        let mut cards = column![].spacing(style::SPACE_MD);
        cards = cards.push(search_bar(
            strings::KEYMAPS_SEARCH,
            filter.query(),
            SEARCH_ID.into(),
            strings::KEYMAPS_CLEAR_SEARCH,
            Message::SearchChanged,
            Message::SearchCleared,
        ));
        let shown = Self::filtered(entries, filter);
        if shown.is_empty() {
            cards = cards.push(text(strings::KEYMAPS_NO_MATCH));
        }
        for group in Group::ALL {
            let mut in_group = shown.iter().filter(|entry| entry.group == group).peekable();
            if in_group.peek().is_none() {
                continue;
            }
            let mut card = SectionCard::new(group.title());
            for entry in in_group {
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
            container(style::scroll_form(cards))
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
    pub fn current<'a>(filter: &FieldFilter) -> Element<'a, Message> {
        Self::view(&Keymap::entries(), filter)
    }

    /// The entries whose action or keys contain every word of the query.
    fn filtered<'e>(entries: &'e [KeymapEntry], filter: &FieldFilter) -> Vec<&'e KeymapEntry> {
        entries
            .iter()
            .filter(|entry| filter.admits_any(&[entry.action, entry.keys]))
            .collect()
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
        let shown = texts(KeymapsWindow::view(&entries, &FieldFilter::default()));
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

    fn filter(query: &str) -> FieldFilter {
        let mut filter = FieldFilter::default();
        filter.set(query);
        filter
    }

    #[test]
    fn the_filter_matches_actions_and_keys_ignoring_case() {
        let entries = Keymap::entries_with(ConnectBarChord::CtrlShift);
        let action = entries[0].action;
        let by_action = KeymapsWindow::filtered(&entries, &filter(&action.to_uppercase()));
        assert!(by_action.iter().any(|entry| entry.action == action));
        assert!(by_action.len() < entries.len());

        let by_keys = KeymapsWindow::filtered(&entries, &filter("CTRL"));
        assert!(!by_keys.is_empty());
        assert!(
            by_keys
                .iter()
                .all(|entry| entry.keys.to_lowercase().contains("ctrl")
                    || entry.action.to_lowercase().contains("ctrl"))
        );
        assert_eq!(
            KeymapsWindow::filtered(&entries, &FieldFilter::default()).len(),
            entries.len()
        );
    }

    #[test]
    fn groups_without_matches_have_no_card_and_no_match_says_so() {
        let entries = Keymap::entries_with(ConnectBarChord::CtrlShift);
        let first = entries[0].group;
        let query = filter(entries[0].action);
        let shown = texts(KeymapsWindow::view(&entries, &query));
        assert!(shown.contains(&first.title().to_owned()));
        assert!(!shown.contains(&strings::KEYMAPS_NO_MATCH.to_owned()));
        let hidden = Group::ALL
            .into_iter()
            .filter(|group| {
                !KeymapsWindow::filtered(&entries, &query)
                    .iter()
                    .any(|entry| entry.group == *group)
            })
            .collect::<Vec<_>>();
        for group in hidden {
            assert!(!shown.contains(&group.title().to_owned()), "{group:?}");
        }

        let shown = texts(KeymapsWindow::view(&entries, &filter("zzzqqq")));
        assert!(shown.contains(&strings::KEYMAPS_NO_MATCH.to_owned()));
        for group in Group::ALL {
            assert!(!shown.contains(&group.title().to_owned()), "{group:?}");
        }
    }

    #[test]
    fn escape_and_the_close_button_both_ask_to_close() {
        let mut ui = Ui::new(KeymapsWindow::current(&FieldFilter::default()));
        assert_eq!(ui.tap(Named::Escape), [Message::Close]);
        drop(ui);

        let mut ui = Ui::new(KeymapsWindow::current(&FieldFilter::default()));
        ui.focus(CLOSE_ID);
        assert_eq!(ui.tap(Named::Enter), [Message::Close]);
    }
}
