//! Turns the dock model into widgets. Thin on purpose: every decision (what is docked, which
//! tabs exist, whether an overlay is open, how big anything is) comes from a [`SlotPlan`] made
//! by [`super::dock::Dock`], where it is tested.

use iced::widget::{button, column, container, mouse_area, row, space, stack, text, tooltip};
use iced::{Alignment, Border, Color, Element, Length, Theme, alignment, mouse};

use super::dock::{SlotPlan, Tab, TabKind};
use super::{Message, PanelHost, PanelId, Panels, Slot};
use crate::widgets::key_button::key_button;
use crate::widgets::named_button::named_icon_button;
use crate::widgets::selection_cue::underlined;
use crate::{layout, strings};

/// Thickness of the draggable resize handle at the docked area's inner edge.
const HANDLE_THICKNESS: f32 = 5.0;
const PADDING: f32 = 4.0;
const HEADER_TEXT_SIZE: f32 = 13.0;
const TAB_TEXT_SIZE: f32 = 12.0;

impl<M: Clone + Send + 'static> Panels<M> {
    /// Fills the left, right and bottom slots (and the overlay) of `slots`. A slot with no
    /// registered panel is left alone, so it keeps its placeholder and default extent. `wrap`
    /// turns the framework's messages into the app's, for example `Message::Panels`.
    pub fn fill_slots<'a>(&'a self, slots: &mut layout::Slots<'a, M>, wrap: fn(Message) -> M) {
        for slot in Slot::ALL {
            let plan = self.dock.plan(slot);
            if plan.is_empty() {
                continue;
            }
            let element = self.slot_view(&plan, wrap);
            let extent = plan.extent();
            match slot {
                Slot::Left => {
                    slots.left = Some(element);
                    slots.extents.left = extent;
                }
                Slot::Right => {
                    slots.right = Some(element);
                    slots.extents.right = extent;
                }
                Slot::Bottom => {
                    slots.bottom = Some(element);
                    slots.extents.bottom = extent;
                }
            }
            if let Some(overlay) = self.overlay_view(&plan, wrap) {
                slots.overlay = Some(overlay);
            }
        }
    }

    fn host_ref(&self, id: &PanelId) -> Option<&dyn PanelHost<M>> {
        self.hosts
            .iter()
            .find(|host| host.id() == *id)
            .map(|host| &**host)
    }

    /// One slot: the docked area and the edge strip, the strip on the window side.
    fn slot_view<'a>(&'a self, plan: &SlotPlan, wrap: fn(Message) -> M) -> Element<'a, M> {
        let docked = (!plan.docked.is_empty()).then(|| self.docked_area(plan, wrap));
        let strip = (!plan.tabs.is_empty()).then(|| self.strip(plan, wrap));
        let parts: Vec<Element<'a, M>> = match plan.slot {
            Slot::Left => strip.into_iter().chain(docked).collect(),
            Slot::Right | Slot::Bottom => docked.into_iter().chain(strip).collect(),
        };
        match plan.slot {
            Slot::Left | Slot::Right => row(parts).height(Length::Fill).into(),
            Slot::Bottom => column(parts).width(Length::Fill).into(),
        }
    }

    /// The persistent area: the docked panels side by side or stacked, and the resize handle.
    fn docked_area<'a>(&'a self, plan: &SlotPlan, wrap: fn(Message) -> M) -> Element<'a, M> {
        let frames = plan
            .docked
            .iter()
            .filter_map(|id| self.host_ref(id))
            .map(|host| self.frame(host, true, wrap));
        let handle = resize_handle(plan.slot, wrap);
        match plan.slot {
            Slot::Left => row![fill(column(frames)), handle]
                .width(plan.size)
                .height(Length::Fill)
                .into(),
            Slot::Right => row![handle, fill(column(frames))]
                .width(plan.size)
                .height(Length::Fill)
                .into(),
            Slot::Bottom => column![handle, fill(row(frames))]
                .width(Length::Fill)
                .height(plan.size)
                .into(),
        }
    }

    /// The edge strip with one tab per non-docked panel.
    fn strip<'a>(&'a self, plan: &SlotPlan, wrap: fn(Message) -> M) -> Element<'a, M> {
        let tabs = plan
            .tabs
            .iter()
            .filter_map(|tab| Some((tab, self.host_ref(&tab.id)?)))
            .map(|(tab, host)| tab_button(plan.slot, tab, host, plan.labelled(), wrap));
        match plan.slot {
            Slot::Left | Slot::Right => container(column(tabs).spacing(PADDING))
                .width(plan.strip_thickness())
                .height(Length::Fill)
                .padding(2.0)
                .style(container::bordered_box)
                .into(),
            Slot::Bottom => container(row(tabs).spacing(PADDING))
                .width(Length::Fill)
                .height(plan.strip_thickness())
                .padding(2.0)
                .style(container::bordered_box)
                .into(),
        }
    }

    /// The overlay for the slot's open auto-hide panel: a backdrop that closes it when clicked
    /// and the panel anchored to the slot's edge of the workspace.
    fn overlay_view<'a>(
        &'a self,
        plan: &SlotPlan,
        wrap: fn(Message) -> M,
    ) -> Option<Element<'a, M>> {
        let host = self.host_ref(plan.overlay.as_ref()?)?;
        let panel = container(self.frame(host, false, wrap)).style(container::bordered_box);
        let anchored = match plan.slot {
            Slot::Left => container(panel.width(plan.size).height(Length::Fill))
                .align_x(alignment::Horizontal::Left),
            Slot::Right => container(panel.width(plan.size).height(Length::Fill))
                .align_x(alignment::Horizontal::Right),
            Slot::Bottom => container(panel.width(Length::Fill).height(plan.size))
                .align_y(alignment::Vertical::Bottom),
        }
        .width(Length::Fill)
        .height(Length::Fill);
        let backdrop =
            mouse_area(fill(space::horizontal())).on_press(wrap(Message::DismissOverlay));
        Some(stack![backdrop, anchored].into())
    }

    /// A panel's header (title, pin and collapse buttons) above its content.
    fn frame<'a>(
        &'a self,
        host: &'a dyn PanelHost<M>,
        docked: bool,
        wrap: fn(Message) -> M,
    ) -> Element<'a, M> {
        let id = host.id();
        let focused = self.dock.focus() == Some(&id);
        let (pin_label, close_label) = if docked {
            (strings::PANEL_UNPIN, strings::PANEL_COLLAPSE)
        } else {
            (strings::PANEL_PIN, strings::PANEL_HIDE)
        };
        let header = panel_header(
            host.title(),
            focused,
            [
                header_button(pin_label, wrap(Message::TogglePinned(id.clone()))),
                header_button(close_label, wrap(Message::ToggleCollapsed(id))),
            ],
        );

        focus_frame(
            column![
                header,
                container(host.view())
                    .padding(PADDING)
                    .width(Length::Fill)
                    .height(Length::Fill),
            ]
            .width(Length::Fill)
            .height(Length::Fill),
            focused,
        )
    }
}

/// Leading marker on the focused panel's title. A shape, so the focused panel is identifiable
/// without color (monochrome display, color blindness).
pub(super) const FOCUS_MARKER: &str = "> ";
/// Width of the frame drawn around the focused panel, in logical pixels.
pub(super) const FOCUS_FRAME_WIDTH: f32 = 2.0;

/// The header text of a panel: the title, led by [`FOCUS_MARKER`] while the panel has focus.
pub(super) fn header_title(title: &str, focused: bool) -> String {
    if focused {
        format!("{FOCUS_MARKER}{title}")
    } else {
        title.to_owned()
    }
}

/// The header row shared by every panel: the title (marked and colored while `focused`) and the
/// `actions` buttons on its right.
pub(super) fn panel_header<'a, M: 'a>(
    title: &str,
    focused: bool,
    actions: impl IntoIterator<Item = Element<'a, M>>,
) -> Element<'a, M> {
    let title = text(header_title(title, focused))
        .size(HEADER_TEXT_SIZE)
        .width(Length::Fill)
        .style(if focused {
            text::primary
        } else {
            text::default
        });
    row![title]
        .extend(actions)
        .spacing(PADDING)
        .padding(PADDING)
        .align_y(Alignment::Center)
        .into()
}

/// Wraps a panel in the frame that marks keyboard focus: [`FOCUS_FRAME_WIDTH`] thick while
/// focused, transparent but the same size otherwise, so focus moving does not shift the layout.
pub(super) fn focus_frame<'a, M: 'a>(
    content: impl Into<Element<'a, M>>,
    focused: bool,
) -> Element<'a, M> {
    container(content)
        .padding(FOCUS_FRAME_WIDTH)
        .width(Length::Fill)
        .height(Length::Fill)
        .style(move |theme: &Theme| focus_frame_style(theme, focused))
        .into()
}

fn focus_frame_style(theme: &Theme, focused: bool) -> container::Style {
    let color = if focused {
        theme.extended_palette().primary.strong.color
    } else {
        Color::TRANSPARENT
    };
    container::Style {
        border: Border {
            color,
            width: FOCUS_FRAME_WIDTH,
            radius: 0.0.into(),
        },
        ..container::Style::default()
    }
}

/// Makes `content` take all the space its parent offers.
fn fill<'a, M: 'a>(content: impl Into<Element<'a, M>>) -> Element<'a, M> {
    container(content)
        .width(Length::Fill)
        .height(Length::Fill)
        .into()
}

fn header_button<'a, M: Clone + 'a>(label: &'static str, message: M) -> Element<'a, M> {
    key_button(text(label).size(TAB_TEXT_SIZE))
        .padding([1.0, PADDING])
        .style(button::text)
        .on_press(message)
        .into()
}

/// Whether an edge tab is emphasised: its panel is open as the overlay or collapsed from the
/// docked area. The bar under the tab says the same as the fill, so it reads without color.
fn stands_out(tab: &Tab) -> bool {
    tab.open || tab.kind == TabKind::Collapsed
}

/// An edge tab: the panel's icon, its title as the name of the control (hover tooltip, and a tip
/// while the tab has keyboard focus), and the title drawn beside the icon when `labelled`.
fn tab_button<'a, M: Clone + Send + 'static>(
    slot: Slot,
    tab: &Tab,
    host: &'a dyn PanelHost<M>,
    labelled: bool,
    wrap: fn(Message) -> M,
) -> Element<'a, M> {
    let stands_out = stands_out(tab);
    let style = if stands_out {
        button::primary
    } else {
        button::secondary
    };
    let position = match slot {
        Slot::Left => tooltip::Position::Right,
        Slot::Right => tooltip::Position::Left,
        Slot::Bottom => tooltip::Position::Top,
    };
    let button = named_icon_button(
        host.icon(),
        host.title(),
        Some(wrap(Message::TabClicked(tab.id.clone()))),
    )
    .labelled(labelled)
    .size(TAB_TEXT_SIZE)
    .padding([1.0, PADDING])
    .width(if labelled && slot != Slot::Bottom {
        Length::Fill
    } else {
        Length::Shrink
    })
    .position(position)
    .style(style);
    underlined(button, stands_out)
}

/// The draggable strip between a docked area and the workspace.
fn resize_handle<'a, M: Clone + 'a>(slot: Slot, wrap: fn(Message) -> M) -> Element<'a, M> {
    let (bar, cursor) = match slot {
        Slot::Left | Slot::Right => (
            container(space::vertical())
                .width(HANDLE_THICKNESS)
                .height(Length::Fill),
            mouse::Interaction::ResizingHorizontally,
        ),
        Slot::Bottom => (
            container(space::horizontal())
                .width(Length::Fill)
                .height(HANDLE_THICKNESS),
            mouse::Interaction::ResizingVertically,
        ),
    };
    mouse_area(bar.style(container::secondary))
        .on_press(wrap(Message::ResizeStarted(slot)))
        .interaction(cursor)
        .into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::theme::{ThemeCatalog, floor};
    use crate::widgets::named_button::ControlName;

    /// A panel with nothing in it, for the framework's own chrome.
    struct Blank(&'static str);

    impl PanelHost<Message> for Blank {
        fn id(&self) -> PanelId {
            PanelId::new(self.0)
        }
        fn title(&self) -> &str {
            self.0
        }
        fn icon(&self) -> &str {
            "B"
        }
        fn slots(&self) -> &[Slot] {
            &Slot::ALL
        }
        fn view(&self) -> Element<'_, Message> {
            space::horizontal().into()
        }
    }

    fn debug(rows: Vec<Vec<Message>>) -> Vec<String> {
        rows.into_iter()
            .map(|messages| format!("{messages:?}"))
            .collect()
    }

    /// Tab reaches every button of the panel chrome and Enter or Space presses it: the pin and
    /// collapse buttons of a docked panel's header, and the edge tab of a collapsed one.
    #[test]
    fn the_header_buttons_and_edge_tabs_are_reached_by_tab_and_pressed_by_enter_and_space() {
        use iced::keyboard::key::Named;

        use crate::panels::focus_probe::Probe;

        let mut panels = Panels::<Message>::default();
        panels.register(Blank("tree"), Slot::Left).expect("left");
        panels.register(Blank("log"), Slot::Bottom).expect("bottom");
        let _ = panels.update(Message::ToggleCollapsed(PanelId::new("log")));
        let mut slots = layout::Slots::default();
        panels.fill_slots(&mut slots, |message| message);

        for key in [Named::Enter, Named::Space] {
            let left = slots.left.take().expect("left slot");
            let pressed = debug(Probe::new(left).activate_each(key));
            assert_eq!(
                pressed,
                [
                    "[TogglePinned(PanelId(\"tree\"))]",
                    "[ToggleCollapsed(PanelId(\"tree\"))]"
                ],
                "{key:?}"
            );

            let bottom = slots.bottom.take().expect("bottom slot");
            let pressed = debug(Probe::new(bottom).activate_each(key));
            assert_eq!(pressed, ["[TabClicked(PanelId(\"log\"))]"], "{key:?}");

            // `fill_slots` made fresh elements for the next key.
            slots = layout::Slots::default();
            panels.fill_slots(&mut slots, |message| message);
        }
    }

    /// Panels `tree` (left), `log` (bottom) and `side` (right), all collapsed to edge tabs.
    fn collapsed_panels() -> Panels<Message> {
        let mut panels = Panels::<Message>::default();
        panels.register(Blank("tree"), Slot::Left).expect("left");
        panels.register(Blank("log"), Slot::Bottom).expect("bottom");
        panels.register(Blank("side"), Slot::Right).expect("right");
        for id in ["tree", "log", "side"] {
            let _ = panels.update(Message::ToggleCollapsed(PanelId::new(id)));
        }
        panels
    }

    /// The name of every control in each edge strip: `(left, right, bottom)`.
    fn strip_names(panels: &Panels<Message>) -> [Vec<ControlName>; 3] {
        use crate::widgets::annotated::probe::collect;

        let mut slots = layout::Slots::default();
        panels.fill_slots(&mut slots, |message| message);
        let names = |slot: Option<Element<'_, Message>>| {
            collect::<ControlName, Message>(slot.expect("a strip"))
        };
        [
            names(slots.left.take()),
            names(slots.right.take()),
            names(slots.bottom.take()),
        ]
    }

    fn name(name: &str, labelled: bool) -> ControlName {
        ControlName {
            glyph: "B".to_owned(),
            name: name.to_owned(),
            labelled,
        }
    }

    #[test]
    fn every_edge_tab_carries_its_panel_title_as_its_name() {
        let panels = collapsed_panels();

        let [left, right, bottom] = strip_names(&panels);

        // The left and right strips are icon only by default, the bottom one shows both.
        assert_eq!(left, [name("tree", false)]);
        assert_eq!(right, [name("side", false)]);
        assert_eq!(bottom, [name("log", true)]);
    }

    #[test]
    fn the_edge_label_layout_flag_shows_titles_on_the_side_strips_and_widens_them() {
        let mut panels = collapsed_panels();
        let icon_only = panels.dock().plan(Slot::Left).extent();
        assert_eq!(icon_only, super::super::dock::STRIP_THICKNESS);

        panels.set_edge_labels(true);

        let [left, right, bottom] = strip_names(&panels);
        assert_eq!(left, [name("tree", true)]);
        assert_eq!(right, [name("side", true)]);
        assert_eq!(bottom, [name("log", true)]);
        for slot in [Slot::Left, Slot::Right] {
            assert_eq!(
                panels.dock().plan(slot).extent(),
                super::super::dock::LABELLED_STRIP_WIDTH,
                "{slot:?} makes room for the titles"
            );
        }
        assert_eq!(
            panels.dock().plan(Slot::Bottom).extent(),
            super::super::dock::STRIP_THICKNESS,
            "the bottom strip keeps its height"
        );
    }

    #[test]
    fn an_edge_tab_has_a_bar_exactly_when_it_is_open_or_collapsed() {
        use crate::widgets::selection_cue::{Shape::Bar, probe::cues};

        let host = Blank("tree");
        let cue = |kind, open| {
            let tab = Tab {
                id: host.id(),
                kind,
                open,
            };
            cues(tab_button(Slot::Left, &tab, &host, false, |message| {
                message
            }))
        };

        assert_eq!(cue(TabKind::AutoHide, false), [(Bar, false)]);
        assert_eq!(cue(TabKind::AutoHide, true), [(Bar, true)]);
        assert_eq!(cue(TabKind::Collapsed, false), [(Bar, true)]);
    }

    #[test]
    fn the_focused_header_differs_in_its_text_not_only_its_color() {
        assert_eq!(header_title("Commands", false), "Commands");
        assert_eq!(header_title("Commands", true), "> Commands");
        assert_ne!(
            header_title("Commands", true),
            header_title("Commands", false)
        );
    }

    #[test]
    fn the_focus_frame_is_drawn_only_around_the_focused_panel_and_never_moves_the_layout() {
        for app_theme in ThemeCatalog::builtin().themes() {
            let theme = app_theme.iced();
            let focused = focus_frame_style(&theme, true).border;
            let idle = focus_frame_style(&theme, false).border;

            assert_eq!(focused.width, FOCUS_FRAME_WIDTH, "{}", app_theme.id);
            assert_eq!(idle.width, focused.width, "{}: same size", app_theme.id);
            assert!(focused.color.a > 0.99, "{}: visible", app_theme.id);
            assert_eq!(idle.color.a, 0.0, "{}: invisible", app_theme.id);
        }
    }

    #[test]
    fn the_focus_frame_stands_out_from_the_page_in_every_built_in_theme() {
        for app_theme in ThemeCatalog::builtin().themes() {
            let theme = app_theme.iced();
            let frame = focus_frame_style(&theme, true).border.color;
            let page = theme.extended_palette().background.base.color;
            let ratio = frame.relative_contrast(page);

            assert!(
                ratio >= floor::SELECTION,
                "{}: focus frame contrast {ratio:.2}",
                app_theme.id
            );
        }
    }
}
