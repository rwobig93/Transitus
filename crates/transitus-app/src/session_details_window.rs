//! The details window: everything one session says about itself, in full, with a selectable text
//! and a Copy button per section and, for a connected SSH session, Forwards and Close.
//!
//! [`SessionDetailsWindows`] is the owner the app keeps, one entry per
//! [`WindowRole::SessionDetails`](crate::windows::WindowRole) window. A tab has at most one
//! window: asking again for the same tab brings it forward (`windows_for`). The window shows the
//! texts of the session's details as of the last [`SessionDetailsWindows::sync`], which the app
//! calls whenever the session may have changed, so the window follows the session and keeps a
//! selection while the text of a section stays the same.
//!
//! Escape, Close and the title bar close the window.

use std::collections::HashMap;

use iced::widget::{column, container, responsive, row, space, text, text_editor};
use iced::{Alignment, Element, Font, Length, Task, window};

use crate::dialogs::ModalKeys;
use crate::session::status_bar::SessionDetails;
use crate::strings;
use crate::style;
use crate::widgets::readonly_text::ReadonlyText;
use crate::widgets::ui::{ButtonKind, ButtonRow, WindowHeader};
use crate::workspace::TabId;

/// The tallest the text of a section grows before it scrolls.
const SECTION_MAX_HEIGHT: f32 = 320.0;

/// The height of one line of the text of a section.
const LINE_HEIGHT: f32 = style::TEXT_BASE * 1.4;

/// The narrowest the window gets (`ChildKind::SessionDetails.min_size()`).
const MIN_WINDOW_WIDTH: f32 = 400.0;

/// The width the text of a section loses to the page padding, the scrollbar and the padding of
/// the editor.
const TEXT_INSET: f32 = 4.0 * style::SPACE_SM + 10.0;

/// A glyph's width as a share of the font size, rounded up so the estimate errs high.
const GLYPH_WIDTH_RATIO: f32 = 0.6;

/// How many characters of the text of a section fit one row in a window `width` wide, never
/// fewer than at the narrowest window.
fn chars_per_row(width: f32) -> usize {
    ((width.max(MIN_WINDOW_WIDTH) - TEXT_INSET) / (style::TEXT_BASE * GLYPH_WIDTH_RATIO)) as usize
}

/// The rows `text` takes when each row holds `chars_per_row` characters: every logical line
/// takes at least one row and one more for each further `chars_per_row` characters.
fn visual_rows(text: &str, chars_per_row: usize) -> usize {
    let per_row = chars_per_row.max(1);
    let rows: usize = text
        .lines()
        .map(|line| line.chars().count().div_ceil(per_row).max(1))
        .sum();
    rows.max(1)
}

/// The height of the text of a section: tall enough for its wrapped rows, up to the cap.
fn text_height(text: &str, chars_per_row: usize) -> f32 {
    let rows = visual_rows(text, chars_per_row) as f32;
    (rows * LINE_HEIGHT + 2.0 * style::SPACE_SM).min(SECTION_MAX_HEIGHT)
}

/// A message of one details window.
#[derive(Clone, Debug)]
pub enum Message {
    /// Escape and the Close button.
    Close,
    /// The Forwards button: opens the forwards window of the session.
    Forwards,
    /// An action of the text of a section; it is read-only, so edits are dropped.
    Edit(usize, text_editor::Action),
    /// The Copy button of a section.
    Copy(usize),
    /// The `Copied` mark of the numbered copy of a section ended; an older one is ignored.
    CopyEnded(usize, u32),
}

/// The Close button.
pub const CLOSE_ID: &str = "session-details-close";

/// One section of a window: its heading and text.
struct Section {
    heading: &'static str,
    danger: bool,
    shown: ReadonlyText,
}

/// What one window shows: the tab and the sections of its details.
struct Shown {
    tab: TabId,
    sections: Vec<Section>,
}

/// The details windows, the tab each one shows.
#[derive(Default)]
pub struct SessionDetailsWindows {
    open: HashMap<window::Id, Shown>,
}

impl SessionDetailsWindows {
    /// Starts showing the details of `tab` in `window`; [`Self::sync`] fills it.
    pub fn open(&mut self, window: window::Id, tab: TabId) {
        self.open.insert(
            window,
            Shown {
                tab,
                sections: Vec::new(),
            },
        );
    }

    /// The windows showing the details of `tab`.
    pub fn windows_for(&self, tab: TabId) -> impl Iterator<Item = window::Id> + '_ {
        self.open
            .iter()
            .filter(move |(_, shown)| shown.tab == tab)
            .map(|(&window, _)| window)
    }

    /// The tab `window` shows the details of.
    pub fn tab(&self, window: window::Id) -> Option<TabId> {
        self.open.get(&window).map(|shown| shown.tab)
    }

    /// Every window with the tab it shows.
    pub fn windows(&self) -> impl Iterator<Item = (window::Id, TabId)> + '_ {
        self.open.iter().map(|(&window, shown)| (window, shown.tab))
    }

    /// The text of the section under `heading` in `window`, for tests.
    #[cfg(test)]
    pub(crate) fn text_of(&self, window: window::Id, heading: &str) -> Option<&str> {
        self.open
            .get(&window)?
            .sections
            .iter()
            .find(|section| section.heading == heading)
            .map(|section| section.shown.text())
    }

    /// Shows the current `details` in `window`. A section whose text did not change keeps its
    /// selection and its Copy mark.
    pub fn sync(&mut self, window: window::Id, details: &SessionDetails) {
        let Some(shown) = self.open.get_mut(&window) else {
            return;
        };
        let mut old = std::mem::take(&mut shown.sections);
        shown.sections = details
            .texts()
            .into_iter()
            .map(|detail| {
                let mut section = old
                    .iter()
                    .position(|section| section.heading == detail.heading)
                    .map(|at| old.swap_remove(at))
                    .unwrap_or_else(|| Section {
                        heading: detail.heading,
                        danger: detail.danger,
                        shown: ReadonlyText::default(),
                    });
                section.danger = detail.danger;
                section.shown.set_text(detail.text);
                section
            })
            .collect();
    }

    /// Carries out a message of the text of a section; the task ends the Copy mark later.
    pub fn update(&mut self, window: window::Id, message: Message) -> Task<Message> {
        let Some(shown) = self.open.get_mut(&window) else {
            return Task::none();
        };
        match message {
            Message::Edit(at, action) => {
                if let Some(section) = shown.sections.get_mut(at) {
                    section.shown.perform(action);
                }
            }
            Message::Copy(at) => {
                if let Some(section) = shown.sections.get_mut(at) {
                    return section.shown.copy(move |copy| Message::CopyEnded(at, copy));
                }
            }
            Message::CopyEnded(at, copy) => {
                if let Some(section) = shown.sections.get_mut(at) {
                    section.shown.copy_ended(copy);
                }
            }
            Message::Close | Message::Forwards => {}
        }
        Task::none()
    }

    /// The content of `window`, with the Forwards button when `forwards`; empty for a window
    /// that shows no tab or whose session is gone (closing).
    pub fn view(&self, window: window::Id, forwards: bool) -> Element<'_, Message> {
        let Some(shown) = self.open.get(&window) else {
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
            responsive(move |size| {
                let per_row = chars_per_row(size.width);
                let sections = shown
                    .sections
                    .iter()
                    .enumerate()
                    .fold(column![].spacing(style::SPACE_SM), |all, (at, section)| {
                        all.push(Self::section_view(at, section, per_row))
                    });
                container(style::scroll_form(sections))
                    .padding(style::SPACE_SM)
                    .width(Length::Fill)
                    .height(Length::Fill)
                    .into()
            }),
            buttons
        ]
        .height(Length::Fill);
        ModalKeys::new("session-details")
            .with_tab_traversal()
            .cancel(Message::Close)
            .wrap(page.into())
    }

    /// One section: its heading with the Copy button, and its text tall enough for its lines.
    fn section_view(at: usize, section: &Section, chars_per_row: usize) -> Element<'_, Message> {
        let heading = text(section.heading).size(style::TEXT_SM);
        let heading = if section.danger {
            heading.style(text::danger)
        } else {
            heading.style(crate::theme::secondary_text)
        };
        let label = if section.shown.copied() {
            strings::SESSION_DETAILS_COPIED
        } else {
            strings::SESSION_DETAILS_COPY
        };
        let height = text_height(section.shown.text(), chars_per_row);
        column![
            row![
                heading,
                space::horizontal(),
                ButtonKind::Secondary
                    .compact(label)
                    .on_press(Message::Copy(at))
            ]
            .align_y(Alignment::Center),
            section.shown.view_with(
                move |action| Message::Edit(at, action),
                Length::Fixed(height),
                Font::DEFAULT
            )
        ]
        .spacing(2)
        .into()
    }

    /// Drops the windows `is_open` says are gone.
    pub fn retain_open(&mut self, is_open: impl Fn(window::Id) -> bool) {
        self.open.retain(|&window, _| is_open(window));
    }
}

#[cfg(test)]
mod tests {
    use std::task::{Context, Poll, Waker};

    use iced::futures::StreamExt;
    use iced::keyboard::key::Named;
    use iced::widget::text_editor::Action;

    use super::*;
    use crate::credential_origin::probe::texts;
    use crate::dialogs::keys::harness::Ui;

    fn details() -> SessionDetails {
        SessionDetails::new("alice@h:22 - connected")
            .section(
                strings::SESSION_DETAILS_CONNECTION,
                [
                    (strings::SESSION_DETAIL_PROTOCOL, Some("SSH".to_owned())),
                    (strings::SESSION_DETAIL_ENDPOINT, Some("h:22".to_owned())),
                ],
            )
            .warnings(["first warning".to_owned()])
    }

    fn open_window() -> (SessionDetailsWindows, window::Id) {
        let mut windows = SessionDetailsWindows::default();
        let window = window::Id::unique();
        windows.open(window, TabId::test(4));
        windows.sync(window, &details());
        (windows, window)
    }

    fn clipboard_writes(task: Task<Message>) -> Vec<String> {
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

    fn position(windows: &SessionDetailsWindows, window: window::Id, heading: &str) -> usize {
        windows.open[&window]
            .sections
            .iter()
            .position(|section| section.heading == heading)
            .expect("section")
    }

    #[test]
    fn rows_count_wrapped_lines_not_logical_lines() {
        assert_eq!(visual_rows("short", 10), 1);
        assert_eq!(visual_rows("", 10), 1);
        assert_eq!(visual_rows(&"x".repeat(30), 10), 3);
        assert_eq!(visual_rows(&"x".repeat(31), 10), 4);
        assert_eq!(visual_rows(&format!("a\n\n{}", "x".repeat(20)), 10), 4);
    }

    #[test]
    fn a_wider_window_fits_more_characters_per_row_and_never_a_taller_section() {
        let value = "h".repeat(500);
        let narrow = chars_per_row(MIN_WINDOW_WIDTH);
        let wide = chars_per_row(1000.0);

        assert!(wide > narrow);
        assert_eq!(chars_per_row(MIN_WINDOW_WIDTH - 100.0), narrow);
        assert!(visual_rows(&value, wide) < visual_rows(&value, narrow));
        assert!(text_height(&value, wide) <= text_height(&value, narrow));
    }

    #[test]
    fn a_long_single_line_value_grows_the_section_within_the_cap() {
        let mut windows = SessionDetailsWindows::default();
        let window = window::Id::unique();
        windows.open(window, TabId::test(4));
        windows.sync(
            window,
            &SessionDetails::new("summary").section(
                strings::SESSION_DETAILS_CONNECTION,
                [(strings::SESSION_DETAIL_ENDPOINT, Some("h".repeat(500)))],
            ),
        );
        let long = &windows.open[&window].sections
            [position(&windows, window, strings::SESSION_DETAILS_CONNECTION)];

        let height = text_height(long.shown.text(), chars_per_row(MIN_WINDOW_WIDTH));

        assert!(height > LINE_HEIGHT + 2.0 * style::SPACE_SM);
        assert!(height <= SECTION_MAX_HEIGHT);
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
    fn the_view_shows_a_heading_and_a_copy_button_per_section_and_a_closed_window_is_empty() {
        let (windows, window) = open_window();

        let shown = texts(windows.view(window, false));
        assert_eq!(shown[0], strings::SESSION_DETAILS_TITLE);
        for heading in [
            strings::SESSION_DETAILS_SUMMARY,
            strings::SESSION_DETAILS_CONNECTION,
            strings::SESSION_DETAILS_WARNINGS,
        ] {
            assert!(shown.contains(&heading.to_owned()), "{shown:?}");
        }
        assert_eq!(
            shown
                .iter()
                .filter(|text| **text == strings::SESSION_DETAILS_COPY)
                .count(),
            3,
            "{shown:?}"
        );
        assert!(
            !shown.contains(&strings::SESSION_DETAILS_OPEN_FORWARDS.to_owned()),
            "{shown:?}"
        );

        assert!(texts(windows.view(window::Id::unique(), false)).is_empty());
    }

    #[test]
    fn forwards_is_offered_only_when_asked_for() {
        let (windows, window) = open_window();

        let shown = texts(windows.view(window, true));

        assert!(
            shown.contains(&strings::SESSION_DETAILS_OPEN_FORWARDS.to_owned()),
            "{shown:?}"
        );
    }

    #[test]
    fn escape_and_the_close_button_both_ask_to_close() {
        let (windows, window) = open_window();

        let mut ui = Ui::new(windows.view(window, true));
        assert!(matches!(ui.tap(Named::Escape).as_slice(), [Message::Close]));
        drop(ui);

        let mut ui = Ui::new(windows.view(window, true));
        ui.focus(CLOSE_ID);
        assert!(matches!(ui.tap(Named::Enter).as_slice(), [Message::Close]));
    }

    #[tokio::test]
    async fn copy_puts_exactly_that_section_on_the_clipboard_and_flips_the_label() {
        let (mut windows, window) = open_window();
        let connection = position(&windows, window, strings::SESSION_DETAILS_CONNECTION);

        let task = windows.update(window, Message::Copy(connection));

        assert_eq!(
            clipboard_writes(task),
            [format!(
                "{}\n{}",
                strings::session_detail_row(strings::SESSION_DETAIL_PROTOCOL, "SSH"),
                strings::session_detail_row(strings::SESSION_DETAIL_ENDPOINT, "h:22"),
            )]
        );
        let shown = texts(windows.view(window, false));
        assert_eq!(
            shown
                .iter()
                .filter(|text| **text == strings::SESSION_DETAILS_COPIED)
                .count(),
            1,
            "{shown:?}"
        );

        let _ = windows.update(window, Message::CopyEnded(connection, 1));
        let shown = texts(windows.view(window, false));
        assert!(
            !shown.contains(&strings::SESSION_DETAILS_COPIED.to_owned()),
            "{shown:?}"
        );
    }

    #[test]
    fn a_sync_keeps_the_selection_of_an_unchanged_section_and_follows_a_changed_one() {
        let (mut windows, window) = open_window();
        let connection = position(&windows, window, strings::SESSION_DETAILS_CONNECTION);
        let _ = windows.update(window, Message::Edit(connection, Action::SelectAll));

        windows.sync(window, &details().warnings(["second warning".to_owned()]));

        let sections = &windows.open[&window].sections;
        assert_eq!(
            sections[connection].shown.selection().as_deref(),
            Some(sections[connection].shown.text())
        );
        let warnings = position(&windows, window, strings::SESSION_DETAILS_WARNINGS);
        assert_eq!(sections[warnings].shown.text(), "second warning");
        assert!(sections[warnings].danger);
        assert!(!sections[connection].danger);
    }
}
