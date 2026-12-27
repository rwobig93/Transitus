//! A strip of tabs joined to the pane below it, shared by the session properties window and the
//! profile editors.
//!
//! Each tab is a [`key_button`] in the [`style::tab_button`] look, so it takes part in Tab
//! traversal and Enter/Space activation like any other control. The selected tab keeps the
//! [`marked`] and [`underlined`] cues, so the selection shows by shape and not only by fill.
//! [`tab_pane`] puts the strip on top of a bordered pane whose top edge is the rule under the
//! tabs.
//!
//! ```ignore
//! let strip = tab_strip(tabs, selected, Message::Tab).selected_id(TAB_ID);
//! tab_pane(strip, body)
//! ```

use iced::advanced::widget::Id;
use iced::widget::{column, container, row, text};
use iced::{Element, Length};

use super::key_button::key_button;
use super::selection_cue::{DEFAULT_TEXT_SIZE, marked, underlined_fit};
use crate::style;

/// Horizontal and vertical padding of one tab.
pub const TAB_PADDING: [f32; 2] = [4.0, 10.0];
/// Gap between two tabs.
pub const TAB_GAP: f32 = 2.0;

/// One tab of a [`TabStrip`].
struct Tab<Message> {
    label: String,
    selected: bool,
    on_press: Message,
}

/// The tab row built by [`tab_strip`].
pub struct TabStrip<Message> {
    tabs: Vec<Tab<Message>>,
    selected_id: Option<Id>,
}

/// A strip with one tab per `(value, label)`; `selected` marks the tab whose value it equals and
/// pressing a tab publishes `on_select(value)`.
pub fn tab_strip<T, Message>(
    tabs: impl IntoIterator<Item = (T, String)>,
    selected: T,
    on_select: impl Fn(T) -> Message,
) -> TabStrip<Message>
where
    T: Copy + PartialEq,
{
    TabStrip {
        tabs: tabs
            .into_iter()
            .map(|(value, label)| Tab {
                label,
                selected: value == selected,
                on_press: on_select(value),
            })
            .collect(),
        selected_id: None,
    }
}

impl<Message: Clone + 'static> TabStrip<Message> {
    /// Gives the selected tab's button `id`, for a view that focuses it when it opens.
    #[must_use]
    pub fn selected_id(mut self, id: impl Into<Id>) -> Self {
        self.selected_id = Some(id.into());
        self
    }

    /// The tabs in one row.
    pub fn view<'a>(self) -> Element<'a, Message> {
        let selected_id = self.selected_id;
        row(self.tabs.into_iter().map(|tab| {
            let selected = tab.selected;
            let button = key_button(marked(text(tab.label), selected, DEFAULT_TEXT_SIZE))
                .on_press(tab.on_press)
                .padding(TAB_PADDING)
                .style(move |theme, status| style::tab_button(theme, status, selected));
            let button = match &selected_id {
                Some(id) if selected => button.id(id.clone()),
                _ => button,
            };
            underlined_fit(button, selected)
        }))
        .spacing(TAB_GAP)
        .into()
    }
}

/// `strip` above a bordered pane around `body`, so the tabs and the body read as one object. The
/// pane fills the height when `body` does.
pub fn tab_pane<'a, Message: Clone + 'static>(
    strip: TabStrip<Message>,
    body: impl Into<Element<'a, Message>>,
) -> Element<'a, Message> {
    let body = body.into();
    let height = body.as_widget().size_hint().height.fluid();
    column![
        strip.view(),
        container(body)
            .padding(style::SPACE_SM)
            .width(Length::Fill)
            .style(style::tab_pane)
    ]
    .height(height)
    .into()
}

#[cfg(test)]
mod tests {
    use iced::keyboard::key::Named;
    use iced::widget::button::Status;
    use iced::{Event, Point, mouse};

    use super::*;
    use crate::theme::ThemeCatalog;
    use crate::widgets::selection_cue::{Shape, probe::flags};
    use crate::widgets::test_support::modal::Ui;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Kind {
        General,
        Ssh,
        Rdp,
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    enum Msg {
        Pick(Kind),
    }

    fn strip(selected: Kind) -> TabStrip<Msg> {
        tab_strip(
            [
                (Kind::General, "General".to_owned()),
                (Kind::Ssh, "SSH".to_owned()),
                (Kind::Rdp, "RDP".to_owned()),
            ],
            selected,
            Msg::Pick,
        )
    }

    fn click(ui: &mut Ui<'_, Msg>, at: Point) -> Vec<Msg> {
        let press = Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left));
        let release = Event::Mouse(mouse::Event::ButtonReleased(mouse::Button::Left));
        ui.send(&[press, release], Some(at))
    }

    #[test]
    fn clicking_along_the_strip_reports_each_tab_in_order() {
        let mut ui = Ui::new(strip(Kind::General).view());
        let mut reported = Vec::new();
        for x in (0..900).step_by(2) {
            for message in click(&mut ui, Point::new(x as f32, 10.0)) {
                if reported.last() != Some(&message) {
                    reported.push(message);
                }
            }
        }

        assert_eq!(
            reported,
            [
                Msg::Pick(Kind::General),
                Msg::Pick(Kind::Ssh),
                Msg::Pick(Kind::Rdp)
            ]
        );
    }

    #[test]
    fn each_tab_is_as_wide_as_its_title_and_not_a_share_of_the_row() {
        let mut ui = Ui::new(strip(Kind::General).view());
        let last_hit = (0..900)
            .rev()
            .step_by(2)
            .find(|&x| !click(&mut ui, Point::new(x as f32, 10.0)).is_empty());

        assert!(last_hit.is_some_and(|x| x < 260), "{last_hit:?}");
    }

    #[test]
    fn the_keyboard_walks_the_tabs_and_activates_the_focused_one() {
        let mut ui = Ui::new(strip(Kind::General).view());
        assert_eq!(ui.focused_position(), None);

        for position in 0..3 {
            ui.tab();
            assert_eq!(ui.focused_position(), Some(position));
        }
        ui.shift_tab();
        assert_eq!(ui.focused_position(), Some(1));
        assert_eq!(ui.tap(Named::Enter), [Msg::Pick(Kind::Ssh)]);
    }

    #[test]
    fn only_the_selected_tab_has_a_marker_and_a_bar() {
        for (selected, expected) in [
            (Kind::General, [true, false, false]),
            (Kind::Ssh, [false, true, false]),
            (Kind::Rdp, [false, false, true]),
        ] {
            assert_eq!(
                flags(strip(selected).view(), Shape::Marker),
                expected,
                "{selected:?}"
            );
            assert_eq!(
                flags(strip(selected).view(), Shape::Bar),
                expected,
                "{selected:?}"
            );
        }
    }

    #[test]
    fn the_selected_id_lands_on_the_selected_tab_only() {
        let mut ui = Ui::new(strip(Kind::Ssh).selected_id("strip-selected").view());
        let ids: Vec<bool> = ui
            .focusables()
            .into_iter()
            .map(|(id, _)| id == Some(Ui::<Msg>::named("strip-selected")))
            .collect();
        assert_eq!(ids, [false, true, false]);

        ui.focus("strip-selected");
        assert_eq!(ui.focused_position(), Some(1));
    }

    #[test]
    fn a_pane_around_a_body_keeps_the_strip_focusable() {
        let view = tab_pane(strip(Kind::General), text("body"));
        let mut ui = Ui::new(view);
        assert_eq!(ui.focusables().len(), 3);
    }

    #[test]
    fn the_active_tab_differs_from_an_inactive_one_in_every_built_in_theme() {
        for app_theme in ThemeCatalog::builtin().themes() {
            let theme = app_theme.iced();
            let active = style::tab_button(&theme, Status::Active, true);
            let inactive = style::tab_button(&theme, Status::Active, false);
            let hovered = style::tab_button(&theme, Status::Hovered, false);

            assert_ne!(active.background, inactive.background, "{}", app_theme.id);
            assert_ne!(hovered.background, inactive.background, "{}", app_theme.id);
            assert_ne!(active.background, hovered.background, "{}", app_theme.id);
        }
    }
}
