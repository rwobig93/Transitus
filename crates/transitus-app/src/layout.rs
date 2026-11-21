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
//! panel regions are not drawn at all, and neither is the status bar when
//! [`Slots::status_visible`] is false. An item fills its region by setting one field where
//! `App::view` builds the slots. The panel regions are filled by the panel framework (`panels/`),
//! which also sets their sizes in [`Extents`] and the [`Slots::overlay`] drawn over the workspace.

use iced::widget::{column, container, row, space, stack, text};
use iced::{Alignment, Element, Length, Theme};

use crate::widgets::icon::Icon;
use crate::widgets::named_button::{NamedButton, named_icon};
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
    /// Whether the status bar strip is drawn at all; hidden, the workspace takes its room.
    pub status_visible: bool,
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
            status_visible: true,
            extents: Extents::default(),
            overlay: None,
        }
    }
}

/// Height of the toolbar strip, which is also the main window's custom title bar.
pub const TOOLBAR_HEIGHT: f32 = 40.0;
pub const STATUS_BAR_HEIGHT: f32 = 28.0;
const STATUS_SEPARATOR_HEIGHT: f32 = 16.0;
/// The room beside a session segment: the application text gets one part and the segment three,
/// so the text is clipped before the segment loses its buttons.
const APP_TEXT_PORTION: u16 = 1;
const SEGMENT_PORTION: u16 = 3;
const PADDING: f32 = 6.0;
/// The size of a toolbar icon button's glyph.
const TOOLBAR_ICON_SIZE: f32 = 16.0;
/// The clear space between two toolbar groups, with the separator centered in it.
pub const TOOLBAR_GAP: f32 = style::SPACE_MD * 2.0;
const SEPARATOR_HEIGHT: f32 = 24.0;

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
    let status = slots
        .status_visible
        .then(|| Element::from(status_region(fill(slots.status, Region::StatusBar))));

    let centre = column![workspace].extend(bottom).width(Length::Fill);
    let body = row![].extend(left).push(centre).height(Length::Fill);

    column![toolbar, body].extend(status).into()
}

/// Arranges only the toolbar, workspace and status bar of `slots`, without panel regions: the
/// main window in Session-list mode, where the session list is the content.
pub fn view_without_panels<'a, M: 'a>(slots: Slots<'a, M>) -> Element<'a, M> {
    let fill = |slot: Option<Element<'a, M>>, region| slot.unwrap_or_else(|| placeholder(region));
    let status = slots
        .status_visible
        .then(|| Element::from(status_region(fill(slots.status, Region::StatusBar))));
    column![
        toolbar_region(fill(slots.toolbar, Region::MenuToolbar)),
        container(fill(slots.workspace, Region::Workspace))
            .width(Length::Fill)
            .height(Length::Fill),
    ]
    .extend(status)
    .into()
}

/// The toolbar's strip: a fixed height on the panel fill between dividers.
fn toolbar_region<'a, M: 'a>(content: Element<'a, M>) -> container::Container<'a, M> {
    container(content)
        .height(TOOLBAR_HEIGHT)
        .width(Length::Fill)
        .style(style::bar)
}

/// The status bar's strip, drawn like the toolbar's. The main window's layout uses it for the
/// status slot; a detached workspace window puts its own [`StatusBar`] in one.
pub fn status_region<'a, M: 'a>(content: Element<'a, M>) -> container::Container<'a, M> {
    container(content)
        .height(STATUS_BAR_HEIGHT)
        .width(Length::Fill)
        .style(style::bar)
}

/// The strip a hidden status bar leaves for the failures and warnings pills that exist: the pills
/// alone at the right, drawn like the status bar's strip.
pub fn pills_strip<'a, M: 'a>(
    failures: Option<Element<'a, M>>,
    warnings: Option<Element<'a, M>>,
) -> container::Container<'a, M> {
    status_region(
        StatusBar::new(String::new())
            .failures(failures)
            .warnings(warnings)
            .into(),
    )
}

/// A labelled empty box standing in for a region nobody has filled yet.
fn placeholder<'a, M: 'a>(region: Region) -> Element<'a, M> {
    container(text(strings::region_label(region)).style(crate::theme::secondary_text))
        .center(Length::Fill)
        .style(style::panel)
        .into()
}

/// A toolbar button drawn as `icon` and named `name` by its tooltip, sending `message`.
pub fn toolbar_icon<'a, M: Clone + 'a>(
    icon: Icon,
    name: &'a str,
    message: M,
) -> NamedButton<'a, M> {
    named_icon(icon, name, Some(message))
        .size(TOOLBAR_ICON_SIZE)
        .padding(PADDING)
}

/// The toolbar's Settings button, sending `open_settings`.
pub fn settings_button<M: Clone + 'static>(open_settings: M) -> Element<'static, M> {
    toolbar_icon(Icon::Settings, strings::NAV_SETTINGS, open_settings).into()
}

/// The id of the toolbar's View button, which a closing View menu returns focus to.
pub const VIEW_BUTTON: &str = "toolbar-view";

/// The toolbar's View button, sending `open`.
pub fn view_button<M: Clone + 'static>(open: M) -> Element<'static, M> {
    toolbar_icon(Icon::Eye, strings::NAV_VIEW, open)
        .id(VIEW_BUTTON)
        .into()
}

/// The vertical line between two toolbar groups, centered in a [`TOOLBAR_GAP`] wide slot.
pub fn separator<'a, M: 'a>() -> Element<'a, M> {
    container(
        container(space::vertical())
            .width(style::BORDER)
            .height(SEPARATOR_HEIGHT)
            .style(separator_line),
    )
    .center_x(TOOLBAR_GAP)
    .center_y(Length::Fill)
    .into()
}

fn separator_line(theme: &Theme) -> container::Style {
    container::Style {
        background: Some(crate::theme::Derived::border(theme).into()),
        ..container::Style::default()
    }
}

/// Toolbar buttons side by side with the same space between each pair.
pub fn button_group<'a, M: 'a>(
    buttons: impl IntoIterator<Item = Element<'a, M>>,
) -> Element<'a, M> {
    row(buttons)
        .spacing(style::SPACE_SM)
        .align_y(Alignment::Center)
        .into()
}

/// The toolbar: an optional `leading` element, the `connect` bar and the `right` buttons with a
/// separator in a [`TOOLBAR_GAP`] between the groups. The connect bar gives way first when the
/// window is narrow, so the gaps hold at every width. Without `leading` its place stays empty,
/// so the connect bar keeps its widget state when `leading` comes and goes.
pub fn toolbar_row<'a, M: 'a>(
    leading: Option<Element<'a, M>>,
    connect: Element<'a, M>,
    right: Element<'a, M>,
) -> Element<'a, M> {
    row![
        leading.unwrap_or_else(|| space().into()),
        connect,
        separator(),
        right
    ]
    .width(Length::Fill)
    .padding([0.0, style::SPACE_SM])
    .align_y(Alignment::Center)
    .into()
}

/// The status bar's content: the panels notice on one clipped line and, after a separator, the
/// segment of the active session when there is one. Without a notice the segment fills the row
/// and no separator is drawn. The text is clipped to its share of the row
/// ([`APP_TEXT_PORTION`]), so the segment keeps its room. A warnings pill ends the row and keeps
/// its width. Put it in a [`status_region`], which the main window's layout does for its status
/// slot.
///
/// An update pill is drawn on top of the right end of the row instead of taking a cell, so the
/// text and the segment keep their width and the pill hides what lies under it. The warnings pill
/// then joins it in that layer, left of it, so neither is covered by the other. The focus order
/// is the text and segment, the Details button of a tab without a segment, the failed runs pill,
/// the warnings pill, then the update pill.
pub struct StatusBar<'a, M> {
    text: String,
    session: Option<Element<'a, M>>,
    failures: Option<Element<'a, M>>,
    warnings: Option<Element<'a, M>>,
    details: Option<Element<'a, M>>,
    update: Option<Element<'a, M>>,
}

impl<'a, M: 'a> StatusBar<'a, M> {
    pub fn new(text: String) -> Self {
        Self {
            text,
            session: None,
            failures: None,
            warnings: None,
            details: None,
            update: None,
        }
    }

    /// Adds the session segment after the text, behind a separator.
    pub fn session(mut self, segment: Option<Element<'a, M>>) -> Self {
        self.session = segment;
        self
    }

    /// Adds the Details button of a tab that has no session segment, after the text. A tab with
    /// a segment has the button in it, so the app passes only one of the two.
    pub fn details(mut self, button: Option<Element<'a, M>>) -> Self {
        self.details = button;
        self
    }

    /// Adds the failed script runs pill, left of the warnings pill.
    pub fn failures(mut self, pill: Option<Element<'a, M>>) -> Self {
        self.failures = pill;
        self
    }

    /// Adds the warnings pill at the far right. The pill keeps its own width; the text and the
    /// segment give way to it, so it is never clipped or overlapped.
    pub fn warnings(mut self, pill: Option<Element<'a, M>>) -> Self {
        self.warnings = pill;
        self
    }

    /// Draws the update pill over the right end of the row, over the text and the segment.
    pub fn update(mut self, pill: Option<Element<'a, M>>) -> Self {
        self.update = pill;
        self
    }
}

impl<'a, M: 'a> From<StatusBar<'a, M>> for Element<'a, M> {
    fn from(bar: StatusBar<'a, M>) -> Self {
        let content: Element<'a, M> = match (bar.text.is_empty(), bar.session) {
            (true, Some(segment)) => container(segment).width(Length::Fill).clip(true).into(),
            (true, None) => space().into(),
            (false, session) => {
                let line = text(bar.text).size(13).wrapping(text::Wrapping::None);
                match session {
                    Some(segment) => row![
                        container(line)
                            .width(Length::FillPortion(APP_TEXT_PORTION))
                            .clip(true),
                        status_separator(),
                        container(segment)
                            .width(Length::FillPortion(SEGMENT_PORTION))
                            .clip(true)
                    ]
                    .spacing(style::SPACE_MD)
                    .align_y(Alignment::Center)
                    .width(Length::Fill)
                    .into(),
                    None => line.into(),
                }
            }
        };
        let content: Element<'a, M> = match bar.details {
            Some(button) => row![container(content).width(Length::Fill).clip(true), button]
                .spacing(style::SPACE_MD)
                .align_y(Alignment::Center)
                .into(),
            None => content,
        };
        // Left of the update pill and in this order: the failed runs, then the warnings.
        let side: Vec<Element<'a, M>> = bar.failures.into_iter().chain(bar.warnings).collect();
        let content = match (bar.update, side.is_empty()) {
            (Some(update), _) => {
                let pills = row![]
                    .extend(side)
                    .push(update)
                    .spacing(style::SPACE_MD)
                    .align_y(Alignment::Center);
                stack![
                    container(content)
                        .center_y(Length::Fill)
                        .width(Length::Fill),
                    container(pills)
                        .align_right(Length::Fill)
                        .center_y(Length::Fill)
                ]
                .width(Length::Fill)
                .height(Length::Fill)
                .into()
            }
            // The row hands the pills their own cells; clipping the text cell keeps unwrapped text
            // from being drawn over them, since a layer draws all its text after all its quads.
            (None, false) => row![container(content).width(Length::Fill).clip(true)]
                .extend(side)
                .spacing(style::SPACE_MD)
                .align_y(Alignment::Center)
                .into(),
            (None, true) => content,
        };
        container(content)
            .padding([2.0, PADDING])
            .center_y(Length::Fill)
            .width(Length::Fill)
            .into()
    }
}

/// The short vertical line between the application text and the session segment.
fn status_separator<'a, M: 'a>() -> Element<'a, M> {
    container(space::vertical())
        .width(style::BORDER)
        .height(STATUS_SEPARATOR_HEIGHT)
        .style(separator_line)
        .into()
}

#[cfg(test)]
mod tests {
    use iced::widget::space;

    use super::*;

    /// The Settings button is reached by Tab and pressed by Enter or Space.
    #[test]
    fn the_settings_button_works_from_the_keyboard() {
        use iced::keyboard::key::Named;

        use crate::panels::focus_probe::Probe;

        for key in [Named::Enter, Named::Space] {
            let mut probe = Probe::new(settings_button("settings"));
            let pressed = probe.activate_each(key);

            assert_eq!(pressed, [vec!["settings"]], "{key:?}");
        }
    }

    #[test]
    fn the_view_button_works_from_the_keyboard() {
        use iced::keyboard::key::Named;

        use crate::panels::focus_probe::Probe;

        for key in [Named::Enter, Named::Space] {
            let mut probe = Probe::new(view_button("view"));
            let pressed = probe.activate_each(key);

            assert_eq!(pressed, [vec!["view"]], "{key:?}");
        }
    }

    /// What a laid out toolbar reports: every focusable widget in order and every container.
    #[derive(Default)]
    struct Placed {
        focusables: Vec<(Option<iced::advanced::widget::Id>, iced::Rectangle)>,
        containers: Vec<(Option<iced::advanced::widget::Id>, iced::Rectangle)>,
    }

    impl iced::advanced::widget::Operation for Placed {
        fn focusable(
            &mut self,
            id: Option<&iced::advanced::widget::Id>,
            bounds: iced::Rectangle,
            _: &mut dyn iced::advanced::widget::operation::focusable::Focusable,
        ) {
            self.focusables.push((id.cloned(), bounds));
        }

        fn container(&mut self, id: Option<&iced::advanced::widget::Id>, bounds: iced::Rectangle) {
            self.containers.push((id.cloned(), bounds));
        }

        fn traverse(
            &mut self,
            operate: &mut dyn FnMut(&mut dyn iced::advanced::widget::Operation),
        ) {
            operate(self);
        }
    }

    impl Placed {
        fn separators(&self) -> Vec<iced::Rectangle> {
            self.containers
                .iter()
                .map(|(_, bounds)| *bounds)
                .filter(|bounds| bounds.width == style::BORDER && bounds.height == SEPARATOR_HEIGHT)
                .collect()
        }
    }

    /// The real toolbar parts: the connect bar at `connect_width`, the Profiles button, the
    /// unlocked vault's buttons and the Settings button.
    struct Parts {
        connect: crate::widgets::connect_bar::ConnectBar,
        lock: crate::session_lock::SessionLock,
        _dir: tempfile::TempDir,
    }

    impl Parts {
        fn new(connect_width: f32) -> Self {
            let dir = tempfile::tempdir().expect("tempdir");
            let kek = transitus_vault::MasterPasswordKek::for_tests(
                transitus_core::logging::Secret::new("master password".to_owned()),
            )
            .expect("kek");
            let vault = transitus_vault::Vault::create(&dir.path().join("vault"), &kek)
                .expect("create vault");
            let mut connect = crate::widgets::connect_bar::ConnectBar::new("toolbar-test-connect");
            connect.set_width(connect_width);
            Self {
                connect,
                lock: crate::session_lock::SessionLock::new(Some(vault)),
                _dir: dir,
            }
        }

        fn row(&self) -> Element<'_, &'static str> {
            self.row_after(None)
        }

        fn row_after<'a>(
            &'a self,
            leading: Option<Element<'a, &'static str>>,
        ) -> Element<'a, &'static str> {
            use crate::session_lock::Message as Lock;
            use crate::widgets::connect_bar::Placement;

            let right = button_group(
                [crate::dialogs::profile_editors::toolbar().map(|_| "profiles")]
                    .into_iter()
                    .chain(self.lock.toolbar().map(|vault| {
                        vault.map(|message| match message {
                            Lock::Manage => "credentials",
                            Lock::Lock => "lock",
                            other => panic!("unexpected {other:?}"),
                        })
                    }))
                    .chain([view_button("view"), settings_button("settings")]),
            );
            toolbar_row(
                leading,
                container(self.connect.view(Placement::Toolbar).map(|_| "connect"))
                    .width(Length::Fill)
                    .id("toolbar-test-connect-region")
                    .into(),
                right,
            )
        }

        fn placed(&self, window: f32) -> Placed {
            let mut probe =
                crate::panels::focus_probe::Probe::new(container(self.row()).width(window).into());
            let mut placed = Placed::default();
            probe.operate(&mut placed);
            placed
        }
    }

    fn region(placed: &Placed) -> iced::Rectangle {
        placed
            .containers
            .iter()
            .find(|(id, _)| {
                id.as_ref()
                    == Some(&iced::advanced::widget::Id::new(
                        "toolbar-test-connect-region",
                    ))
            })
            .map(|(_, bounds)| *bounds)
            .expect("the connect bar region")
    }

    /// The gap before the right buttons holds with the connect bar at its widest, and the
    /// right buttons are spaced the same.
    #[test]
    fn the_connect_bar_leaves_a_gap_and_the_right_buttons_are_evenly_spaced() {
        use crate::panels::state::CONNECT_WIDTH_MAX;

        let parts = Parts::new(CONNECT_WIDTH_MAX);
        for window in [1280.0, 700.0] {
            let placed = parts.placed(window);
            let [profiles, credentials, lock, view, settings] = placed.focusables
                [placed.focusables.len() - 5..]
                .iter()
                .map(|(_, bounds)| *bounds)
                .collect::<Vec<_>>()
                .try_into()
                .expect("five right buttons");
            let connect = region(&placed);

            assert!(
                profiles.x - (connect.x + connect.width) >= TOOLBAR_GAP,
                "{window}: gap {}",
                profiles.x - (connect.x + connect.width)
            );
            assert_eq!(
                credentials.x - (profiles.x + profiles.width),
                lock.x - (credentials.x + credentials.width),
                "{window}: even spacing"
            );
            assert_eq!(
                lock.x - (credentials.x + credentials.width),
                view.x - (lock.x + lock.width),
                "{window}: even spacing to View"
            );
            assert_eq!(
                view.x - (lock.x + lock.width),
                settings.x - (view.x + view.width),
                "{window}: even spacing to Settings"
            );
            assert_eq!(
                credentials.x - (profiles.x + profiles.width),
                style::SPACE_SM,
                "{window}"
            );
            assert!(
                settings.x + settings.width <= window - style::SPACE_SM,
                "{window}: inside the row padding"
            );
        }
    }

    #[test]
    fn a_leading_element_sits_left_of_the_connect_bar_and_none_leaves_the_row_as_it_was() {
        let parts = Parts::new(crate::panels::state::CONNECT_WIDTH_DEFAULT);
        let alone = region(&parts.placed(1280.0));
        assert_eq!(
            alone.x,
            style::SPACE_SM,
            "nothing in front of the connect bar"
        );

        let leading = container(space())
            .width(120.0)
            .height(20.0)
            .id("toolbar-test-leading")
            .into();
        let mut probe = crate::panels::focus_probe::Probe::new(
            container(parts.row_after(Some(leading)))
                .width(1280.0)
                .into(),
        );
        let mut placed = Placed::default();
        probe.operate(&mut placed);
        let leading = placed
            .containers
            .iter()
            .find(|(id, _)| {
                id.as_ref() == Some(&iced::advanced::widget::Id::new("toolbar-test-leading"))
            })
            .map(|(_, bounds)| *bounds)
            .expect("the leading element");
        let connect = region(&placed);
        assert_eq!(leading.x, style::SPACE_SM);
        assert_eq!(
            connect.x,
            leading.x + leading.width,
            "the connect bar follows it"
        );
    }

    #[test]
    fn one_separator_divides_the_connect_bar_from_the_right_buttons() {
        let parts = Parts::new(crate::panels::state::CONNECT_WIDTH_DEFAULT);
        let placed = parts.placed(1280.0);
        let separators = placed.separators();
        let connect = region(&placed);
        let profiles = placed.focusables[placed.focusables.len() - 5].1;

        assert_eq!(separators.len(), 1);
        assert!(
            separators[0].x >= connect.x + connect.width && separators[0].x < profiles.x,
            "between the connect bar and the right buttons"
        );
        assert!(separators.iter().all(|line| line.y > 0.0));
    }

    /// Tab visits the connect bar's controls, then Profiles, Credentials, Lock vault and
    /// Settings; the separator takes no focus.
    #[test]
    fn tab_visits_the_connect_bar_then_the_right_buttons_in_order() {
        use crate::panels::focus_probe::Probe;
        use crate::widgets::connect_bar::Placement;

        let parts = Parts::new(crate::panels::state::CONNECT_WIDTH_DEFAULT);
        let connect_controls =
            Probe::new(parts.connect.view(Placement::Toolbar).map(|_| ())).focusable_count();
        assert!(connect_controls >= 2, "the connect bar has controls");

        let mut probe = Probe::new(parts.row());
        let pressed = probe.activate_each(iced::keyboard::key::Named::Enter);

        assert_eq!(pressed.len(), connect_controls + 5);
        // The connect bar may publish as focus leaves it; each button's own press comes last.
        let last = |at: usize| pressed[at].last().copied();
        let end = pressed.len();
        assert_eq!(
            [
                last(end - 5),
                last(end - 4),
                last(end - 3),
                last(end - 2),
                last(end - 1)
            ],
            [
                Some("profiles"),
                Some("credentials"),
                Some("lock"),
                Some("view"),
                Some("settings")
            ]
        );
    }

    /// The five icon buttons are named by their tooltips, and the vault's state is told by the
    /// shape of its icon.
    #[test]
    fn the_right_buttons_are_named_icons_and_the_vault_state_is_told_by_shape() {
        use crate::widgets::named_button::ControlName;

        let parts = Parts::new(crate::panels::state::CONNECT_WIDTH_DEFAULT);
        let names =
            crate::widgets::annotated::probe::collect::<ControlName, &'static str>(parts.row());
        let tail = &names[names.len() - 5..];

        let expected = [
            (Icon::Sliders, strings::PROFILES_TOOLBAR),
            (Icon::KeyRound, strings::VAULT_MANAGE_BUTTON),
            (Icon::LockOpen, strings::VAULT_LOCK_BUTTON),
            (Icon::Eye, strings::NAV_VIEW),
            (Icon::Settings, strings::NAV_SETTINGS),
        ];
        for (control, (icon, name)) in tail.iter().zip(expected) {
            assert_eq!(control.glyph, icon.glyph().to_string(), "{name}");
            assert_eq!(control.name, name);
            assert!(!control.labelled, "{name} is icon only");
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
            status: Some(StatusBar::new(String::new()).into()),
            status_visible: true,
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

    /// The height of the workspace region of the main window layout, with or without panel
    /// regions and with the status bar shown or hidden.
    fn workspace_height(with_panels: bool, status_visible: bool) -> f32 {
        let workspace: container::Container<()> = container(space())
            .width(Length::Fill)
            .height(Length::Fill)
            .id("layout-test-workspace");
        let slots = Slots {
            workspace: Some(workspace.into()),
            status_visible,
            ..Slots::default()
        };
        let arranged = if with_panels {
            view(slots)
        } else {
            view_without_panels(slots)
        };
        let mut probe = crate::panels::focus_probe::Probe::new(arranged);
        let mut placed = Placed::default();
        probe.operate(&mut placed);
        placed
            .containers
            .iter()
            .find(|(id, _)| {
                id.as_ref() == Some(&iced::advanced::widget::Id::new("layout-test-workspace"))
            })
            .map(|(_, bounds)| bounds.height)
            .expect("the workspace")
    }

    #[test]
    fn a_hidden_status_bar_gives_its_strip_to_the_workspace() {
        for with_panels in [true, false] {
            let shown = workspace_height(with_panels, true);
            let hidden = workspace_height(with_panels, false);

            assert_eq!(hidden - shown, STATUS_BAR_HEIGHT);
        }
    }

    /// The status strip holding `bar` in a window `window` wide, laid out.
    fn placed_status(bar: StatusBar<'_, ()>, window: f32) -> Placed {
        let mut probe = crate::panels::focus_probe::Probe::new(
            container(status_region(bar.into())).width(window).into(),
        );
        let mut placed = Placed::default();
        probe.operate(&mut placed);
        placed
    }

    fn crowded_status() -> crate::session::status_bar::SessionStatus {
        use crate::session::status_bar::{Protocol, SessionStatus, Warning};

        let mut status = SessionStatus::new(Protocol::Telnet, "switch:23");
        status.warn(Warning::Unencrypted { message: "second" });
        status.warn(Warning::Unencrypted { message: "third" });
        status.on_ssh_event(&transitus_ssh::events::SshEvent::Banner("Welcome".into()));
        status
    }

    /// The warnings pill the status bar tests put at the end of the row.
    fn pill(count: usize) -> Element<'static, ()> {
        crate::widgets::ui::Pill::new(
            style::PillKind::Warning,
            strings::session_warnings_pill(count),
        )
        .on_press(())
        .id("layout-test-pill")
        .view()
    }

    fn status_separators(placed: &Placed) -> Vec<iced::Rectangle> {
        placed
            .containers
            .iter()
            .map(|(_, bounds)| *bounds)
            .filter(|bounds| {
                bounds.width == style::BORDER && bounds.height == STATUS_SEPARATOR_HEIGHT
            })
            .collect()
    }

    #[test]
    fn a_session_segment_sits_after_a_separator_inside_the_strip_at_every_width() {
        use crate::session::connect::ConnectionState;

        let status = crowded_status();
        let state = ConnectionState::Connected;
        let long = "Panel layout notice  |  ".to_owned() + &"notice ".repeat(80);
        let segment = || Some(crate::session::status_bar::view(&status, &state, |_| ()));
        for window in [900.0, 700.0, 520.0] {
            let bare = placed_status(StatusBar::new("Notice".into()), window);
            assert!(
                status_separators(&bare).is_empty(),
                "no segment, no separator"
            );
            assert!(bare.focusables.is_empty());

            let alone = placed_status(StatusBar::new(String::new()).session(segment()), window);
            assert!(
                status_separators(&alone).is_empty(),
                "no notice, no separator at {window}"
            );
            // Details only; the bar has no Disconnect or SFTP button.
            assert_eq!(alone.focusables.len(), 1, "{window}");
            let with_notice =
                placed_status(StatusBar::new("Notice".into()).session(segment()), window);
            // The segment sits in a container that spans the row; a notice cell shares the row instead.
            let spans_row = |placed: &Placed| {
                placed
                    .containers
                    .iter()
                    .filter(|(_, b)| {
                        (b.x - PADDING).abs() < 0.5
                            && (b.width - (window - 2.0 * PADDING)).abs() < 0.5
                    })
                    .count()
            };
            assert_eq!(
                spans_row(&alone),
                spans_row(&with_notice) + 1,
                "the segment fills the row without a notice at {window}"
            );

            for text in ["Panel layout notice".to_owned(), long.clone()] {
                let placed = placed_status(StatusBar::new(text).session(segment()), window);
                let [separator] = status_separators(&placed)[..] else {
                    panic!("one separator at {window}");
                };
                assert_eq!(placed.focusables.len(), 1, "{window}");
                for (_, bounds) in &placed.focusables {
                    assert!(bounds.x > separator.x, "after the separator at {window}");
                    assert!(
                        bounds.x + bounds.width <= window + 0.5,
                        "inside at {window}"
                    );
                    assert!(bounds.y >= 0.0 && bounds.y + bounds.height <= STATUS_BAR_HEIGHT);
                }
                assert!(
                    separator.x < window / 2.0,
                    "a long text does not push the segment away: {separator:?}"
                );
            }
        }
    }

    #[test]
    fn the_warnings_pill_ends_the_row_and_the_text_and_segment_give_way_at_every_width() {
        use crate::session::connect::ConnectionState;

        let status = crowded_status();
        let state = ConnectionState::Connected;
        let long = "Panel layout notice  |  ".to_owned() + &"notice ".repeat(80);
        let segment = || Some(crate::session::status_bar::view(&status, &state, |_| ()));
        let pill_id = iced::advanced::widget::Id::new("layout-test-pill");
        for window in [900.0, 700.0, 520.0] {
            for count in [1, 3, 12] {
                let placed = placed_status(
                    StatusBar::new(long.clone())
                        .session(segment())
                        .warnings(Some(pill(count))),
                    window,
                );
                let pill_bounds = placed
                    .focusables
                    .iter()
                    .find(|(id, _)| id.as_ref() == Some(&pill_id))
                    .map(|(_, bounds)| *bounds)
                    .expect("the pill");
                assert!(
                    (pill_bounds.x + pill_bounds.width - (window - PADDING)).abs() < 0.5,
                    "the pill ends at the padding at {window}: {pill_bounds:?}"
                );
                assert!(
                    pill_bounds.y >= 0.0 && pill_bounds.y + pill_bounds.height <= STATUS_BAR_HEIGHT,
                    "{pill_bounds:?}"
                );
                assert_eq!(
                    placed.focusables.last().map(|(id, _)| id.as_ref()),
                    Some(Some(&pill_id)),
                    "the pill follows the segment in the focus order"
                );
                let [(_, details)] = &placed.focusables[..placed.focusables.len() - 1] else {
                    panic!("Details before the pill at {window}");
                };
                assert!(
                    details.x + details.width <= pill_bounds.x,
                    "no control overlaps the pill at {window}: {details:?} {pill_bounds:?}"
                );
            }
        }
    }

    /// The update pill the status bar tests draw over the row.
    fn update_pill() -> Element<'static, ()> {
        crate::widgets::ui::Pill::new(style::PillKind::Active, "Update 12.34.56 available")
            .on_press(())
            .id("layout-test-update")
            .view()
    }

    fn bounds_of(placed: &Placed, id: &'static str) -> iced::Rectangle {
        let id = iced::advanced::widget::Id::new(id);
        placed
            .focusables
            .iter()
            .find(|(found, _)| found.as_ref() == Some(&id))
            .map(|(_, bounds)| *bounds)
            .expect("the control")
    }

    #[test]
    fn the_update_pill_is_drawn_over_the_right_end_and_leaves_the_text_at_full_width() {
        use crate::session::connect::ConnectionState;

        let status = crowded_status();
        let state = ConnectionState::Connected;
        let long = "Panel layout notice  |  ".to_owned() + &"notice ".repeat(80);
        let segment = || Some(crate::session::status_bar::view(&status, &state, |_| ()));
        for window in [900.0, 700.0, 520.0] {
            let bare = placed_status(StatusBar::new(long.clone()).session(segment()), window);
            let covered = placed_status(
                StatusBar::new(long.clone())
                    .session(segment())
                    .update(Some(update_pill())),
                window,
            );
            assert_eq!(
                status_separators(&covered),
                status_separators(&bare),
                "the text keeps its width under the pill at {window}"
            );
            let [(_, details), (_, _)] = &covered.focusables[..] else {
                panic!("Details and the pill at {window}");
            };
            assert_eq!(*details, bare.focusables[0].1, "{window}");

            let update = bounds_of(&covered, "layout-test-update");
            assert!(
                (update.x + update.width - (window - PADDING)).abs() < 0.5,
                "the pill ends at the padding at {window}: {update:?}"
            );
            assert!(update.y >= 0.0 && update.y + update.height <= STATUS_BAR_HEIGHT);
            assert!(
                update.x < details.x + details.width,
                "the pill covers the end of the row at {window}: {details:?} {update:?}"
            );
        }
    }

    #[test]
    fn the_update_pill_never_covers_the_warnings_pill_and_is_the_last_control() {
        use crate::session::connect::ConnectionState;

        let status = crowded_status();
        let state = ConnectionState::Connected;
        let long = "Panel layout notice  |  ".to_owned() + &"notice ".repeat(80);
        let segment = || Some(crate::session::status_bar::view(&status, &state, |_| ()));
        for window in [900.0, 700.0, 520.0] {
            let placed = placed_status(
                StatusBar::new(long.clone())
                    .session(segment())
                    .warnings(Some(pill(3)))
                    .update(Some(update_pill())),
                window,
            );
            let order: Vec<_> = placed.focusables.iter().map(|(id, _)| id.clone()).collect();
            let named = |name: &'static str| Some(iced::advanced::widget::Id::new(name));
            assert_eq!(
                order[1..],
                [named("layout-test-pill"), named("layout-test-update")],
                "text, warnings, update at {window}"
            );
            let warnings = bounds_of(&placed, "layout-test-pill");
            let update = bounds_of(&placed, "layout-test-update");
            assert!(
                warnings.x + warnings.width <= update.x,
                "the update pill leaves the warnings pill clear at {window}: {warnings:?} {update:?}"
            );
            assert!(
                (update.x + update.width - (window - PADDING)).abs() < 0.5,
                "{update:?}"
            );
        }
    }

    #[test]
    fn an_update_pill_alone_sits_at_the_right_edge_of_an_empty_bar() {
        let placed = placed_status(
            StatusBar::new(String::new()).update(Some(update_pill())),
            700.0,
        );
        let update = bounds_of(&placed, "layout-test-update");
        assert!(
            (update.x + update.width - (700.0 - PADDING)).abs() < 0.5,
            "{update:?}"
        );
        assert_eq!(placed.focusables.len(), 1);
    }

    #[test]
    fn a_pill_alone_sits_at_the_right_edge_of_an_empty_bar() {
        let placed = placed_status(StatusBar::new(String::new()).warnings(Some(pill(2))), 700.0);
        let [(_, bounds)] = &placed.focusables[..] else {
            panic!("only the pill");
        };
        assert!(
            (bounds.x + bounds.width - (700.0 - PADDING)).abs() < 0.5,
            "{bounds:?}"
        );
    }

    #[test]
    fn the_warnings_strip_is_a_status_bar_high_with_the_pill_at_its_right_edge() {
        let mut probe = crate::panels::focus_probe::Probe::new(
            container(pills_strip(None, Some(pill(2))))
                .width(700.0)
                .into(),
        );
        let mut placed = Placed::default();
        probe.operate(&mut placed);

        let (_, strip) = placed
            .containers
            .iter()
            .find(|(_, bounds)| bounds.height == STATUS_BAR_HEIGHT && bounds.width == 700.0)
            .expect("the strip");
        assert_eq!(strip.height, STATUS_BAR_HEIGHT);
        let [(_, pill)] = &placed.focusables[..] else {
            panic!("only the pill");
        };
        assert!(
            (pill.x + pill.width - (700.0 - PADDING)).abs() < 0.5,
            "{pill:?}"
        );
        assert!(pill.y >= 0.0 && pill.y + pill.height <= STATUS_BAR_HEIGHT);
    }

    #[test]
    fn a_long_notice_ends_at_or_left_of_the_warnings_pill() {
        let long = "Panel layout notice  |  ".to_owned() + &"notice ".repeat(80);
        for window in [900.0, 700.0, 520.0] {
            let placed =
                placed_status(StatusBar::new(long.clone()).warnings(Some(pill(3))), window);
            let pill = bounds_of(&placed, "layout-test-pill");
            let cell = placed
                .containers
                .iter()
                .map(|(_, bounds)| *bounds)
                .filter(|b| b.x < pill.x && b.height <= STATUS_BAR_HEIGHT && b.width > 100.0)
                .min_by(|a, b| (a.x + a.width).total_cmp(&(b.x + b.width)))
                .expect("the text cell");
            assert!(
                cell.x + cell.width <= pill.x,
                "the text cell stops before the pill at {window}: {cell:?} {pill:?}"
            );
        }
    }

    /// The pill's own pixels do not depend on the text beside it: unwrapped text that outruns its
    /// cell used to be drawn over the pill.
    #[test]
    fn a_long_notice_does_not_paint_over_the_warnings_pill() {
        let long = "Panel layout notice  |  ".to_owned() + &"notice ".repeat(80);
        let theme = iced::Theme::Dark;
        let render = |notice: String| {
            let mut probe = crate::panels::focus_probe::Probe::new(
                container(status_region(
                    StatusBar::new(notice).warnings(Some(pill(3))).into(),
                ))
                .width(900.0)
                .into(),
            );
            let mut placed = Placed::default();
            probe.operate(&mut placed);
            let bounds = bounds_of(&placed, "layout-test-pill");
            (probe.pixels(&theme), bounds)
        };
        let (with_text, bounds) = render(long);
        let (without, same) = render(String::new());
        assert_eq!(bounds, same);
        let mut differing = 0;
        for y in bounds.y as usize..(bounds.y + bounds.height) as usize {
            for x in bounds.x as usize..(bounds.x + bounds.width) as usize {
                let at = (y * 900 + x) * 4;
                if with_text[at..at + 4] != without[at..at + 4] {
                    differing += 1;
                }
            }
        }
        assert_eq!(
            differing, 0,
            "pixels of the pill changed under a long notice"
        );
    }

    /// The failed runs pill the status bar tests put left of the warnings pill.
    fn failures_pill(count: usize) -> Element<'static, ()> {
        crate::widgets::ui::Pill::new(
            style::PillKind::Danger,
            strings::trigger_failures_pill(count),
        )
        .on_press(())
        .id("layout-test-failures")
        .view()
    }

    /// How many pixels inside `bounds` differ between two renders of the 900 px wide probe.
    fn differing(a: &[u8], b: &[u8], bounds: iced::Rectangle) -> usize {
        let mut differing = 0;
        for y in bounds.y as usize..(bounds.y + bounds.height) as usize {
            for x in bounds.x as usize..(bounds.x + bounds.width) as usize {
                let at = (y * 900 + x) * 4;
                if a[at..at + 4] != b[at..at + 4] {
                    differing += 1;
                }
            }
        }
        differing
    }

    /// Lays `bar` out in a 900 px wide strip: its pixels in `theme`, the bounds of the controls
    /// with the ids `ids` and everything the layout reported.
    fn drawn_status(
        bar: StatusBar<'_, ()>,
        theme: &Theme,
        ids: &[&'static str],
    ) -> (Vec<u8>, Vec<iced::Rectangle>, Placed) {
        let mut probe = crate::panels::focus_probe::Probe::new(
            container(status_region(bar.into())).width(900.0).into(),
        );
        let mut placed = Placed::default();
        probe.operate(&mut placed);
        let bounds = ids.iter().map(|id| bounds_of(&placed, id)).collect();
        (probe.pixels(theme), bounds, placed)
    }

    const BOTH_PILLS: [&str; 2] = ["layout-test-failures", "layout-test-pill"];

    #[test]
    fn a_long_notice_stays_clear_of_both_pills_in_a_dark_and_a_light_theme() {
        let long = "Panel layout notice  |  ".to_owned() + &"notice ".repeat(80);
        let bar = |notice: String| {
            StatusBar::new(notice)
                .failures(Some(failures_pill(2)))
                .warnings(Some(pill(3)))
        };
        for theme in [Theme::Dark, Theme::Light] {
            let (with_text, pills, placed) = drawn_status(bar(long.clone()), &theme, &BOTH_PILLS);
            let (without, same, _) = drawn_status(bar(String::new()), &theme, &BOTH_PILLS);
            assert_eq!(pills, same);
            assert!(pills[0].x + pills[0].width <= pills[1].x, "{pills:?}");

            let cell = placed
                .containers
                .iter()
                .map(|(_, bounds)| *bounds)
                .filter(|b| b.x < pills[0].x && b.height <= STATUS_BAR_HEIGHT && b.width > 100.0)
                .min_by(|a, b| (a.x + a.width).total_cmp(&(b.x + b.width)))
                .expect("the text cell");
            assert!(
                cell.x + cell.width <= pills[0].x,
                "{theme:?}: the text cell stops before the pills: {cell:?} {pills:?}"
            );
            for bounds in pills {
                assert_eq!(
                    differing(&with_text, &without, bounds),
                    0,
                    "{theme:?}: the text painted over a pill at {bounds:?}"
                );
            }
        }
    }

    /// A tab without a segment has the Details button after the text and before the pills.
    #[test]
    fn the_details_button_of_a_tab_without_a_segment_sits_between_the_text_and_the_pills() {
        use crate::session::status_bar::{DETAILS_BUTTON, details_button};

        let ids = [DETAILS_BUTTON, BOTH_PILLS[0], BOTH_PILLS[1]];
        for notice in ["", "Panel layout notice"] {
            let bar = StatusBar::new(notice.to_owned())
                .details(Some(details_button(Some(()))))
                .failures(Some(failures_pill(2)))
                .warnings(Some(pill(3)));
            let (_, bounds, _) = drawn_status(bar, &Theme::Dark, &ids);
            assert!(
                bounds[0].x + bounds[0].width <= bounds[1].x,
                "{notice:?}: {bounds:?}"
            );
            assert!(bounds[0].height <= STATUS_BAR_HEIGHT, "{bounds:?}");
        }
    }

    /// The detached workspace window's bar has no notice; the long text is the session segment.
    #[test]
    fn a_long_session_segment_stays_clear_of_the_pills_of_a_detached_window_bar() {
        use crate::session::connect::ConnectionState;
        use crate::session::status_bar::{Protocol, SessionStatus};

        let state = ConnectionState::Connected;
        let long_host = "switch-".to_owned() + &"long-host-name-".repeat(30);
        for theme in [Theme::Dark, Theme::Light] {
            for update in [false, true] {
                let render = |host: &str| {
                    let status = SessionStatus::new(Protocol::Telnet, host);
                    let segment = crate::session::status_bar::view(&status, &state, |_| ());
                    let bar = StatusBar::new(String::new())
                        .session(Some(segment))
                        .failures(Some(failures_pill(2)))
                        .warnings(Some(pill(3)))
                        .update(update.then(update_pill));
                    drawn_status(bar, &theme, &BOTH_PILLS)
                };
                let (long, pills, _) = render(&long_host);
                let (short, same, _) = render("switch:23");
                assert_eq!(pills, same);
                // The rounded corners blend with what lies under the pill, so only its body is compared.
                for bounds in pills {
                    assert_eq!(
                        differing(&long, &short, bounds.shrink(4.0)),
                        0,
                        "{theme:?} update {update}: the segment painted over a pill at {bounds:?}"
                    );
                }
            }
        }
    }

    /// The Details button of a long session segment keeps its own pixels: unwrapped summary text
    /// that outruns its cell used to be drawn over the button.
    #[test]
    fn a_long_session_summary_does_not_paint_over_the_details_button() {
        use crate::session::connect::ConnectionState;
        use crate::session::status_bar::{DETAILS_BUTTON, Protocol, SessionStatus};

        let state = ConnectionState::Connected;
        let long_host = "switch-".to_owned() + &"long-host-name-".repeat(30);
        for theme in [Theme::Dark, Theme::Light] {
            for notice in [false, true] {
                for update in [false, true] {
                    let render = |host: &str| {
                        let mut status = SessionStatus::new(Protocol::Telnet, host);
                        status.on_ssh_event(&transitus_ssh::events::SshEvent::Banner(
                            "Welcome".into(),
                        ));
                        let segment = crate::session::status_bar::view(&status, &state, |_| ());
                        let text = if notice { "Panel layout notice" } else { "" };
                        let bar = StatusBar::new(text.to_owned())
                            .session(Some(segment))
                            .update(update.then(update_pill));
                        drawn_status(bar, &theme, &[DETAILS_BUTTON])
                    };
                    let (long, button, _) = render(&long_host);
                    let (short, same, _) = render("switch:23");
                    assert_eq!(button, same);
                    assert_eq!(
                        differing(&long, &short, button[0].shrink(4.0)),
                        0,
                        "{theme:?} notice {notice} update {update}: text over the Details button"
                    );
                }
            }
        }
    }
}
