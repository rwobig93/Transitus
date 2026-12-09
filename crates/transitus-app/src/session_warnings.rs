//! The warnings window: every standing warning of one session, one line each, with Close.
//!
//! [`SessionWarningWindows`] is the owner the app keeps, one entry per
//! [`WindowRole::SessionWarnings`](crate::windows::WindowRole) window. A tab has at most one
//! window: asking again for the same tab brings it forward (`windows_for`). The window keeps no
//! lines of its own: the app passes the session's live warnings to [`SessionWarningWindows::view`]
//! on every draw, so the window follows the session.
//!
//! Escape, Close and the title bar close the window.

use std::collections::HashMap;

use iced::widget::{column, container, space, text};
use iced::{Element, Length, window};

use crate::dialogs::ModalKeys;
use crate::strings;
use crate::style;
use crate::widgets::ui::{ButtonKind, ButtonRow, WindowHeader};
use crate::workspace::TabId;

/// A message of one warnings window: Escape and the Close button both end it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Message {
    Close,
}

/// The Close button.
pub const CLOSE_ID: &str = "session-warnings-close";

/// The warnings windows, the tab each one shows.
#[derive(Default)]
pub struct SessionWarningWindows {
    open: HashMap<window::Id, TabId>,
}

impl SessionWarningWindows {
    /// Starts showing the warnings of `tab` in `window`.
    pub fn open(&mut self, window: window::Id, tab: TabId) {
        self.open.insert(window, tab);
    }

    /// The windows showing the warnings of `tab`.
    pub fn windows_for(&self, tab: TabId) -> impl Iterator<Item = window::Id> + '_ {
        self.open
            .iter()
            .filter(move |(_, shown)| **shown == tab)
            .map(|(&window, _)| window)
    }

    /// The tab `window` shows the warnings of.
    pub fn tab(&self, window: window::Id) -> Option<TabId> {
        self.open.get(&window).copied()
    }

    /// Every window with the tab it shows.
    pub fn windows(&self) -> impl Iterator<Item = (window::Id, TabId)> + '_ {
        self.open.iter().map(|(&window, &tab)| (window, tab))
    }

    /// The content of `window` listing `lines`; empty for a window that shows no tab (closing).
    pub fn view<'a>(&self, window: window::Id, lines: &[String]) -> Element<'a, Message> {
        if !self.open.contains_key(&window) {
            return space().into();
        }
        let mut list = column![].spacing(style::SPACE_SM);
        for line in lines {
            list = list.push(
                text(line.clone())
                    .size(style::TEXT_BASE)
                    .style(text::warning),
            );
        }
        let buttons = container(
            ButtonRow::new().push(
                ButtonKind::Secondary
                    .button(strings::SESSION_WARNINGS_CLOSE)
                    .id(CLOSE_ID)
                    .on_press(Message::Close),
            ),
        )
        .padding(style::SPACE_SM)
        .width(Length::Fill)
        .style(style::bar);
        let page = column![
            container(WindowHeader::new(strings::SESSION_WARNINGS_TITLE))
                .padding(style::SPACE_SM)
                .width(Length::Fill),
            container(style::scroll_form(list))
                .padding(style::SPACE_SM)
                .width(Length::Fill)
                .height(Length::Fill),
            buttons
        ]
        .height(Length::Fill);
        ModalKeys::new("session-warnings")
            .with_tab_traversal()
            .cancel(Message::Close)
            .wrap(page.into())
    }

    /// Drops the windows `is_open` says are gone.
    pub fn retain_open(&mut self, is_open: impl Fn(window::Id) -> bool) {
        self.open.retain(|&window, _| is_open(window));
    }
}

#[cfg(test)]
mod tests {
    use iced::keyboard::key::Named;

    use super::*;
    use crate::credential_origin::probe::texts;
    use crate::dialogs::keys::harness::Ui;

    fn lines() -> Vec<String> {
        vec!["Warning: first".to_owned(), "Warning: second".to_owned()]
    }

    #[test]
    fn a_tab_has_one_window_and_a_closed_window_is_dropped() {
        let mut windows = SessionWarningWindows::default();
        let window = window::Id::unique();
        windows.open(window, TabId::test(4));

        assert_eq!(
            windows.windows_for(TabId::test(4)).collect::<Vec<_>>(),
            [window]
        );
        assert_eq!(windows.windows_for(TabId::test(5)).count(), 0);
        assert_eq!(windows.tab(window), Some(TabId::test(4)));

        windows.retain_open(|_| false);
        assert_eq!(windows.windows_for(TabId::test(4)).count(), 0);
        assert_eq!(windows.tab(window), None);
    }

    #[test]
    fn the_view_lists_every_warning_under_the_title_and_a_closed_window_is_empty() {
        let mut windows = SessionWarningWindows::default();
        let window = window::Id::unique();
        windows.open(window, TabId::test(4));

        let shown = texts(windows.view(window, &lines()));
        assert_eq!(shown[0], strings::SESSION_WARNINGS_TITLE);
        assert!(shown.contains(&"Warning: first".to_owned()), "{shown:?}");
        assert!(shown.contains(&"Warning: second".to_owned()), "{shown:?}");

        assert!(texts(windows.view(window::Id::unique(), &lines())).is_empty());
    }

    #[test]
    fn escape_and_the_close_button_both_ask_to_close() {
        let mut windows = SessionWarningWindows::default();
        let window = window::Id::unique();
        windows.open(window, TabId::test(4));

        let mut ui = Ui::new(windows.view(window, &lines()));
        assert_eq!(ui.tap(Named::Escape), [Message::Close]);
        drop(ui);

        let mut ui = Ui::new(windows.view(window, &lines()));
        ui.focus(CLOSE_ID);
        assert_eq!(ui.tap(Named::Enter), [Message::Close]);
    }
}
