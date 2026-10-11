//! The main window layout: named regions that other items fill.
//!
//! ```text
//! +--------------------------------------------+
//! | toolbar                                    |
//! +--------+-----------------------------------+
//! | left   | workspace                         |
//! | panel  +-----------------------------------+
//! |        | bottom panel                      |
//! +--------+-----------------------------------+
//! | status bar                                 |
//! +--------------------------------------------+
//! ```
//!
//! [`view`] takes a [`Slots`] value with one optional element per region. The toolbar,
//! workspace and status bar show a labelled placeholder when left as `None`; the left and bottom
//! panel regions are not drawn at all. An item fills its region by setting one field where
//! `App::view` builds the slots. The panel regions are filled by the panel framework
//! (`panels/`), which also sets their sizes in [`Extents`] and the [`Slots::overlay`] drawn over
//! the workspace.
//!
//! This module also owns which [`Screen`] the workspace region shows, since the toolbar's
//! navigation buttons are the only thing that changes it.

use iced::widget::{column, container, row, stack, text};
use iced::{Alignment, Element, Length};

use crate::widgets::key_button::key_button;
use crate::{strings, style};

/// A named region of the main window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Region {
    MenuToolbar,
    Workspace,
    StatusBar,
}

#[cfg(test)]
impl Region {
    pub const ALL: [Region; 3] = [Region::MenuToolbar, Region::Workspace, Region::StatusBar];
}

/// What the workspace region currently shows.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Screen {
    #[default]
    Workspace,
    Settings,
}

/// Toolbar actions.
#[derive(Clone, Copy, Debug)]
pub enum Message {
    Show(Screen),
}

/// Applies a toolbar action to the current screen.
pub fn update(screen: &mut Screen, message: Message) {
    match message {
        Message::Show(next) => *screen = next,
    }
}

/// How much window space each panel slot takes: the width of the left slot and the height of the
/// bottom slot. The panel framework sets these from its dock state.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Extents {
    pub left: f32,
    pub bottom: f32,
}

impl Default for Extents {
    fn default() -> Self {
        Self {
            left: 220.0,
            bottom: 140.0,
        }
    }
}

/// The content of every region; `None` shows the placeholder of the toolbar, workspace and
/// status bar and leaves the left and bottom panel regions out.
pub struct Slots<'a, M> {
    pub toolbar: Option<Element<'a, M>>,
    pub left: Option<Element<'a, M>>,
    pub bottom: Option<Element<'a, M>>,
    pub workspace: Option<Element<'a, M>>,
    pub status: Option<Element<'a, M>>,
    /// Sizes of the panel slots.
    pub extents: Extents,
    /// Drawn over the workspace only (an auto-hide panel sliding in), so it never changes the
    /// size of any region.
    pub overlay: Option<Element<'a, M>>,
}

impl<M> Default for Slots<'_, M> {
    fn default() -> Self {
        Self {
            toolbar: None,
            left: None,
            bottom: None,
            workspace: None,
            status: None,
            extents: Extents::default(),
            overlay: None,
        }
    }
}

/// Height of the toolbar strip, which is also the main window's custom title bar.
pub const TOOLBAR_HEIGHT: f32 = 40.0;
const STATUS_BAR_HEIGHT: f32 = 28.0;
const PADDING: f32 = 6.0;

/// Arranges `slots` into the main window layout.
pub fn view<'a, M: 'a>(slots: Slots<'a, M>) -> Element<'a, M> {
    let fill = |slot: Option<Element<'a, M>>, region| slot.unwrap_or_else(|| placeholder(region));

    let toolbar = toolbar_region(fill(slots.toolbar, Region::MenuToolbar));
    let left = slots.left.map(|left| {
        Element::from(
            container(left)
                .width(slots.extents.left)
                .height(Length::Fill),
        )
    });
    let workspace: Element<'a, M> = fill(slots.workspace, Region::Workspace);
    let workspace = match slots.overlay {
        Some(overlay) => stack![workspace, overlay].into(),
        None => workspace,
    };
    let workspace = container(workspace)
        .width(Length::Fill)
        .height(Length::Fill);
    let bottom = slots.bottom.map(|bottom| {
        Element::from(
            container(bottom)
                .width(Length::Fill)
                .height(slots.extents.bottom),
        )
    });
    let status = status_region(fill(slots.status, Region::StatusBar));

    let centre = column![workspace].extend(bottom).width(Length::Fill);
    let body = row![].extend(left).push(centre).height(Length::Fill);

    column![toolbar, body, status].into()
}

/// Arranges only the toolbar, workspace and status bar of `slots`, without panel regions: the
/// main window in Session-list mode, where the session list is the content.
pub fn view_without_panels<'a, M: 'a>(slots: Slots<'a, M>) -> Element<'a, M> {
    let fill = |slot: Option<Element<'a, M>>, region| slot.unwrap_or_else(|| placeholder(region));
    column![
        toolbar_region(fill(slots.toolbar, Region::MenuToolbar)),
        container(fill(slots.workspace, Region::Workspace))
            .width(Length::Fill)
            .height(Length::Fill),
        status_region(fill(slots.status, Region::StatusBar)),
    ]
    .into()
}

/// The toolbar's strip: a fixed height on the panel fill between dividers.
fn toolbar_region<'a, M: 'a>(content: Element<'a, M>) -> container::Container<'a, M> {
    container(content)
        .height(TOOLBAR_HEIGHT)
        .width(Length::Fill)
        .style(style::bar)
}

/// The status bar's strip, drawn like the toolbar's.
fn status_region<'a, M: 'a>(content: Element<'a, M>) -> container::Container<'a, M> {
    container(content)
        .height(STATUS_BAR_HEIGHT)
        .width(Length::Fill)
        .style(style::bar)
}

/// A labelled empty box standing in for a region nobody has filled yet.
fn placeholder<'a, M: 'a>(region: Region) -> Element<'a, M> {
    container(text(strings::region_label(region)).style(crate::theme::secondary_text))
        .center(Length::Fill)
        .style(style::panel)
        .into()
}

/// The toolbar's navigation between screens, the active one disabled. It takes only the room
/// its buttons need; `App::main_view` lays out the rest of the toolbar around it.
pub fn toolbar(active: Screen) -> Element<'static, Message> {
    let nav = |label: &'static str, screen: Screen| {
        let target = (active != screen).then_some(Message::Show(screen));
        key_button(text(label))
            .style(style::button_secondary)
            .on_press_maybe(target)
    };

    row![
        nav(strings::NAV_WORKSPACE, Screen::Workspace),
        nav(strings::NAV_SETTINGS, Screen::Settings),
    ]
    .spacing(PADDING)
    .padding(PADDING)
    .align_y(Alignment::Center)
    .into()
}

/// The status bar showing `status` text.
pub fn status_bar<'a, M: 'a>(status: String) -> Element<'a, M> {
    container(text(status).size(13))
        .padding([2.0, PADDING])
        .center_y(Length::Fill)
        .width(Length::Fill)
        .into()
}

#[cfg(test)]
mod tests {
    use iced::widget::space;

    use super::*;

    #[test]
    fn toolbar_actions_switch_screens() {
        let mut screen = Screen::default();
        assert_eq!(screen, Screen::Workspace);

        update(&mut screen, Message::Show(Screen::Settings));
        assert_eq!(screen, Screen::Settings);

        update(&mut screen, Message::Show(Screen::Workspace));
        assert_eq!(screen, Screen::Workspace);
    }

    /// The toolbar's navigation is reached by Tab and pressed by Enter or Space, and the button
    /// of the screen already showing is neither focusable nor pressable.
    #[test]
    fn the_toolbar_navigation_works_from_the_keyboard() {
        use iced::keyboard::key::Named;

        use crate::panels::focus_probe::Probe;

        for (active, target) in [
            (Screen::Workspace, Screen::Settings),
            (Screen::Settings, Screen::Workspace),
        ] {
            for key in [Named::Enter, Named::Space] {
                let mut probe = Probe::new(toolbar(active));
                let pressed = probe.activate_each(key);

                assert_eq!(pressed.len(), 1, "only the other screen's button");
                assert!(
                    matches!(pressed[0].as_slice(), [Message::Show(shown)] if *shown == target),
                    "{active:?} {key:?}: {pressed:?}"
                );
            }
        }
    }

    /// How many panel regions `view` drew: the children of the body row (the centre column and
    /// the left panel) and of the centre column (the workspace and the bottom panel).
    fn drawn_regions(slots: Slots<'_, ()>) -> (usize, usize) {
        use iced::advanced::widget::Tree;

        let element = view(slots);
        let tree = Tree::new(&element);
        let body = &tree.children[1];
        (
            body.children.len(),
            body.children[body.children.len() - 1].children.len(),
        )
    }

    #[test]
    fn panel_regions_are_drawn_only_when_they_have_content() {
        let content = || Some(space::horizontal().into());
        let (body, centre) = drawn_regions(Slots {
            toolbar: content(),
            workspace: content(),
            ..Slots::default()
        });
        assert_eq!((body, centre), (1, 1), "no left or bottom region");

        let (body, centre) = drawn_regions(Slots {
            workspace: content(),
            left: content(),
            bottom: content(),
            ..Slots::default()
        });
        assert_eq!((body, centre), (2, 2), "left and bottom regions");
    }

    #[test]
    fn every_region_builds_with_and_without_content() {
        let empty: Element<'_, ()> = view(Slots::default());
        drop(empty);

        let filled: Element<'_, ()> = view(Slots {
            toolbar: Some(space::horizontal().into()),
            left: Some(space::horizontal().into()),
            bottom: Some(space::horizontal().into()),
            workspace: Some(space::horizontal().into()),
            status: Some(status_bar(String::new())),
            extents: Extents {
                left: 30.0,
                bottom: 50.0,
            },
            overlay: Some(space::horizontal().into()),
        });
        drop(filled);

        let without_panels: Element<'_, ()> = view_without_panels(Slots {
            workspace: Some(space::horizontal().into()),
            ..Slots::default()
        });
        drop(without_panels);
    }
}
