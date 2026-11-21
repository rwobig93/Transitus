//! The details window: everything one session says about itself, in full, with Close and, for a
//! connected SSH session, Forwards.
//!
//! [`SessionDetailsWindows`] is the owner the app keeps, one entry per
//! [`WindowRole::SessionDetails`](crate::windows::WindowRole) window. A tab has at most one
//! window: asking again for the same tab brings it forward (`windows_for`). The window keeps no
//! details of its own: the app passes the session's live details to
//! [`SessionDetailsWindows::view`] on every draw, so the window follows the session.
//!
//! Escape, Close and the title bar close the window.

use std::collections::HashMap;

use iced::widget::{column, container, space};
use iced::{Element, Length, window};

use crate::dialogs::ModalKeys;
use crate::session::status_bar::SessionDetails;
use crate::strings;
use crate::style;
use crate::widgets::ui::{ButtonKind, ButtonRow, WindowHeader};
use crate::workspace::TabId;

/// A message of one details window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Message {
    /// Escape and the Close button.
    Close,
    /// The Forwards button: opens the forwards window of the session.
    Forwards,
}

/// The Close button.
pub const CLOSE_ID: &str = "session-details-close";

/// The details windows, the tab each one shows.
#[derive(Default)]
pub struct SessionDetailsWindows {
    open: HashMap<window::Id, TabId>,
}

impl SessionDetailsWindows {
    /// Starts showing the details of `tab` in `window`.
    pub fn open(&mut self, window: window::Id, tab: TabId) {
        self.open.insert(window, tab);
    }

    /// The windows showing the details of `tab`.
    pub fn windows_for(&self, tab: TabId) -> impl Iterator<Item = window::Id> + '_ {
        self.open
            .iter()
            .filter(move |(_, shown)| **shown == tab)
            .map(|(&window, _)| window)
    }

    /// The tab `window` shows the details of.
    pub fn tab(&self, window: window::Id) -> Option<TabId> {
        self.open.get(&window).copied()
    }

    /// Every window with the tab it shows.
    pub fn windows(&self) -> impl Iterator<Item = (window::Id, TabId)> + '_ {
        self.open.iter().map(|(&window, &tab)| (window, tab))
    }

    /// The content of `window` showing `details`, with the Forwards button when `forwards`;
    /// empty for a window that shows no tab or whose session is gone (closing).
    pub fn view<'a>(
        &self,
        window: window::Id,
        details: Option<&SessionDetails>,
        forwards: bool,
    ) -> Element<'a, Message> {
        let Some(details) = details.filter(|_| self.open.contains_key(&window)) else {
            return space().into();
        };
        let mut buttons = ButtonRow::new();
        if forwards {
            buttons = buttons.push(
                ButtonKind::Secondary
                    .button(strings::SESSION_DETAILS_OPEN_FORWARDS)
                    .on_press(Message::Forwards),
            );
        }
        buttons = buttons.push(
            ButtonKind::Secondary
                .button(strings::SESSION_DETAILS_CLOSE)
                .id(CLOSE_ID)
                .on_press(Message::Close),
        );
        let buttons = container(buttons)
            .padding(style::SPACE_SM)
            .width(Length::Fill)
            .style(style::bar);
        let page = column![
            container(WindowHeader::new(strings::SESSION_DETAILS_TITLE))
                .padding(style::SPACE_SM)
                .width(Length::Fill),
            container(style::scroll(details.view()))
                .padding(style::SPACE_SM)
                .width(Length::Fill)
                .height(Length::Fill),
            buttons
        ]
        .height(Length::Fill);
        ModalKeys::new("session-details")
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

    fn details() -> SessionDetails {
        SessionDetails::new("alice@h:22 - connected").section(
            strings::SESSION_DETAILS_CONNECTION,
            [(strings::SESSION_DETAIL_PROTOCOL, Some("SSH".to_owned()))],
        )
    }

    fn open_window() -> (SessionDetailsWindows, window::Id) {
        let mut windows = SessionDetailsWindows::default();
        let window = window::Id::unique();
        windows.open(window, TabId::test(4));
        (windows, window)
    }

    #[test]
    fn a_tab_has_one_window_and_a_closed_window_is_dropped() {
        let (mut windows, window) = open_window();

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
    fn the_view_shows_the_details_under_the_title_and_a_closed_window_is_empty() {
        let (windows, window) = open_window();

        let shown = texts(windows.view(window, Some(&details()), false));
        assert_eq!(shown[0], strings::SESSION_DETAILS_TITLE);
        assert!(
            shown.contains(&strings::SESSION_DETAILS_CONNECTION.to_owned()),
            "{shown:?}"
        );
        assert!(
            !shown.contains(&strings::SESSION_DETAILS_OPEN_FORWARDS.to_owned()),
            "{shown:?}"
        );

        assert!(texts(windows.view(window::Id::unique(), Some(&details()), false)).is_empty());
    }

    #[test]
    fn forwards_is_offered_only_when_asked_for() {
        let (windows, window) = open_window();

        let shown = texts(windows.view(window, Some(&details()), true));

        assert!(
            shown.contains(&strings::SESSION_DETAILS_OPEN_FORWARDS.to_owned()),
            "{shown:?}"
        );
    }

    #[test]
    fn escape_and_the_close_button_both_ask_to_close() {
        let (windows, window) = open_window();

        let mut ui = Ui::new(windows.view(window, Some(&details()), true));
        assert_eq!(ui.tap(Named::Escape), [Message::Close]);
        drop(ui);

        let mut ui = Ui::new(windows.view(window, Some(&details()), true));
        ui.focus(CLOSE_ID);
        assert_eq!(ui.tap(Named::Enter), [Message::Close]);
    }
}
