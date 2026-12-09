//! The send text options window: the variables, control characters, keys and pauses a button's
//! text can contain, each with an Insert button that types it into the text box of the button
//! the window was opened for.
//!
//! The catalog ([`SendOptions::all`]) is built from the tables the parser uses
//! ([`Builtin::ALL`], [`KeyToken::NAMED`]) and the keys the send panel has chips for, so a
//! variable or key added to the core appears here. The window keeps no state; at most one is
//! open and the profile editors own which button it inserts into.
//!
//! Escape, Close and the title bar close the window; the window stays open across inserts.

use iced::widget::{column, container, row, text};
use iced::{Alignment, Element, Length};
use transitus_core::button_bar::KeyToken;
use transitus_core::variables::Builtin;

use crate::dialogs::ModalKeys;
use crate::strings;
use crate::style;
use crate::theme::{MONO_FONT, secondary_text};
use crate::widgets::section_card::SectionCard;
use crate::widgets::ui::{ButtonKind, ButtonRow, WindowHeader};

/// A message of the send text options window.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Message {
    /// Types this text into the button's text box.
    Insert(String),
    Close,
}

/// The Close button.
pub const CLOSE_ID: &str = "send-options-close";

/// Width of the name column.
const NAME_WIDTH: f32 = 220.0;

/// A heading of the window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Group {
    Variables,
    Control,
    Keys,
    Pauses,
}

impl Group {
    pub const ALL: [Self; 4] = [Self::Variables, Self::Control, Self::Keys, Self::Pauses];

    pub const fn title(self) -> &'static str {
        match self {
            Self::Variables => strings::SEND_OPTIONS_GROUP_VARIABLES,
            Self::Control => strings::SEND_OPTIONS_GROUP_CONTROL,
            Self::Keys => strings::SEND_OPTIONS_GROUP_KEYS,
            Self::Pauses => strings::SEND_OPTIONS_GROUP_PAUSES,
        }
    }
}

/// One thing the window can insert.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SendOption {
    pub group: Group,
    /// What the user reads: the name of the variable, character or key.
    pub label: String,
    /// The text typed into the box, in the syntax of `transitus_core::button_bar`.
    pub insert: String,
    pub hint: Option<&'static str>,
}

impl SendOption {
    fn new(group: Group, label: impl Into<String>, insert: impl Into<String>) -> Self {
        Self {
            group,
            label: label.into(),
            insert: insert.into(),
            hint: None,
        }
    }

    fn hinted(mut self, hint: &'static str) -> Self {
        self.hint = Some(hint);
        self
    }

    /// The option for pressing `key`: `{key:...}`, named by [`strings::send_options_key`].
    fn key(key: KeyToken) -> Self {
        Self::new(
            Group::Keys,
            strings::send_options_key(key),
            format!("{{key:{key}}}"),
        )
    }
}

pub struct SendOptions;

impl SendOptions {
    /// Every option, grouped in the order of [`Group::ALL`].
    pub fn all() -> Vec<SendOption> {
        let mut options = Vec::new();
        for builtin in Builtin::ALL {
            let (label, hint) = strings::send_options_variable(builtin);
            options.push(
                SendOption::new(Group::Variables, label, format!("{{{}}}", builtin.name()))
                    .hinted(hint),
            );
        }
        for (insert, label, hint) in strings::SEND_OPTIONS_ESCAPES {
            options.push(SendOption::new(Group::Control, label, insert).hinted(hint));
        }
        options.extend(Self::keys());
        options.push(
            SendOption::new(
                Group::Pauses,
                strings::SEND_OPTIONS_DELAY_LABEL,
                "{delay:500ms}",
            )
            .hinted(strings::SEND_OPTIONS_DELAY_HINT),
        );
        options.push(
            SendOption::new(
                Group::Pauses,
                strings::SEND_OPTIONS_PROMPT_LABEL,
                "{prompt:Label|default}",
            )
            .hinted(strings::SEND_OPTIONS_PROMPT_HINT),
        );
        options
    }

    /// The named keys, the Ctrl+letter combinations of the send panel's chips and a few more,
    /// and F1 to F12.
    fn keys() -> Vec<SendOption> {
        let mut keys: Vec<SendOption> = KeyToken::NAMED
            .iter()
            .map(|(_, key)| SendOption::key(*key))
            .collect();
        let chips = strings::COMMAND_KEY_CHIPS
            .iter()
            .filter_map(|(_, key)| match key {
                KeyToken::Ctrl(letter) => Some(*letter),
                _ => None,
            });
        for letter in chips.chain(strings::SEND_OPTIONS_EXTRA_CTRL) {
            let option = SendOption::key(KeyToken::Ctrl(letter));
            keys.push(match strings::send_options_ctrl_hint(letter) {
                Some(hint) => option.hinted(hint),
                None => option,
            });
        }
        keys.extend((1..=12).map(|number| SendOption::key(KeyToken::Function(number))));
        keys
    }

    /// The window's content; `target` names the button it inserts into.
    pub fn view<'a>(target: &str) -> Element<'a, Message> {
        let options = Self::all();
        let mut cards = column![
            text(strings::send_options_target(target)),
            text(strings::SEND_OPTIONS_NOTE)
                .size(style::TEXT_SM)
                .style(secondary_text),
        ]
        .spacing(style::SPACE_SM);
        let mut body = column![].spacing(style::SPACE_MD);
        for group in Group::ALL {
            let mut card = SectionCard::new(group.title());
            for option in options.iter().filter(|option| option.group == group) {
                card = card.push(Self::option_row(option));
            }
            body = body.push(card.into_element());
        }
        cards = cards.push(body);
        let buttons = container(
            ButtonRow::new().push(
                ButtonKind::Secondary
                    .button(strings::SEND_OPTIONS_CLOSE)
                    .id(CLOSE_ID)
                    .on_press(Message::Close),
            ),
        )
        .padding(style::SPACE_SM)
        .width(Length::Fill)
        .style(style::bar);
        let page = column![
            container(WindowHeader::new(strings::SEND_OPTIONS_TITLE))
                .padding(style::SPACE_SM)
                .width(Length::Fill),
            container(style::scroll_form(cards))
                .padding(style::SPACE_SM)
                .width(Length::Fill)
                .height(Length::Fill),
            buttons
        ]
        .height(Length::Fill);
        ModalKeys::new("send-options")
            .with_tab_traversal()
            .cancel(Message::Close)
            .wrap(page.into())
    }

    fn option_row<'a>(option: &SendOption) -> Element<'a, Message> {
        let name = column![
            text(option.label.clone()),
            text(option.insert.clone())
                .size(style::TEXT_SM)
                .font(MONO_FONT)
                .style(secondary_text),
        ]
        .width(NAME_WIDTH);
        row![
            name,
            text(option.hint.unwrap_or_default())
                .size(style::TEXT_SM)
                .style(secondary_text)
                .width(Length::Fill),
            ButtonKind::Secondary
                .compact(strings::SEND_OPTIONS_INSERT)
                .on_press(Message::Insert(option.insert.clone())),
        ]
        .spacing(style::SPACE_SM)
        .align_y(Alignment::Center)
        .into()
    }
}

#[cfg(test)]
mod tests {
    use iced::keyboard::key::Named;
    use transitus_core::button_bar::EscapedString;

    use super::*;
    use crate::credential_origin::probe::texts;
    use crate::dialogs::keys::harness::Ui;

    fn inserts() -> Vec<String> {
        SendOptions::all()
            .into_iter()
            .map(|option| option.insert)
            .collect()
    }

    #[test]
    fn every_option_is_text_the_parser_accepts_on_its_own() {
        for option in SendOptions::all() {
            assert!(
                EscapedString::parse(&option.insert).is_ok(),
                "{} does not parse",
                option.insert
            );
            assert!(!option.label.is_empty(), "{}", option.insert);
        }
    }

    #[test]
    fn every_builtin_variable_and_every_named_key_is_offered() {
        let inserts = inserts();
        for builtin in Builtin::ALL {
            let token = format!("{{{}}}", builtin.name());
            assert!(inserts.contains(&token), "{token}");
        }
        for (name, _) in KeyToken::NAMED {
            let token = format!("{{key:{name}}}");
            assert!(inserts.contains(&token), "{token}");
        }
        for number in 1..=12 {
            assert!(inserts.contains(&format!("{{key:f{number}}}")), "F{number}");
        }
    }

    #[test]
    fn every_key_of_the_send_panel_chips_is_offered_and_nothing_is_offered_twice() {
        let inserts = inserts();
        for (label, key) in strings::COMMAND_KEY_CHIPS {
            assert!(inserts.contains(&format!("{{key:{key}}}")), "{label}");
        }
        let mut sorted = inserts.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(sorted.len(), inserts.len(), "an option is listed twice");
    }

    #[test]
    fn the_window_lists_every_group_and_option() {
        let shown = texts(SendOptions::view("Show version"));
        assert_eq!(shown[0], strings::SEND_OPTIONS_TITLE);
        assert!(shown.contains(&strings::send_options_target("Show version")));
        for group in Group::ALL {
            assert!(shown.contains(&group.title().to_owned()), "{group:?}");
        }
        for option in SendOptions::all() {
            assert!(shown.contains(&option.insert), "{}", option.insert);
            assert!(shown.contains(&option.label), "{}", option.label);
        }
    }

    #[test]
    fn insert_sends_the_first_option_then_escape_and_close_ask_to_close() {
        let mut ui = Ui::new(SendOptions::view("Show version"));
        assert_eq!(ui.tap(Named::Escape), [Message::Close]);
        drop(ui);

        let first = SendOptions::all().remove(0).insert;
        let mut ui = Ui::new(SendOptions::view("Show version"));
        assert!(ui.tap(Named::Tab).is_empty());
        assert_eq!(ui.tap(Named::Enter), [Message::Insert(first)]);
        drop(ui);

        let mut ui = Ui::new(SendOptions::view("Show version"));
        ui.focus(CLOSE_ID);
        assert_eq!(ui.tap(Named::Enter), [Message::Close]);
    }
}
