//! Turns the dock model into widgets. Thin on purpose: every decision (what is docked, which
//! tabs exist, whether an overlay is open, how big anything is) comes from a [`SlotPlan`] made
//! by [`super::dock::Dock`], where it is tested.

use iced::widget::{
    column, container, mouse_area, responsive, row, scrollable, space, stack, tooltip,
};
use iced::{Alignment, Element, Length, Padding, Theme, alignment, mouse};

use super::dock::{SlotPlan, Tab, TabKind};
use super::press_observer::press_observer;
use super::{Message, PanelHost, PanelId, Panels, QuickLayout, Slot};
use crate::theme::Derived;
use crate::widgets::focus_report::focus_report;
use crate::widgets::key_button::key_button;
use crate::widgets::named_button::{ControlName, focus_tip, named_icon_button};
use crate::widgets::selection_cue::{underlined, underlined_fit};
use crate::widgets::ui::{ButtonKind, DrawerHeader};
use crate::{layout, strings, style};

/// Thickness of the draggable resize handle at the docked area's inner edge.
const HANDLE_THICKNESS: f32 = 5.0;
const PADDING: f32 = style::SPACE_XS;
const TAB_TEXT_SIZE: f32 = style::TEXT_SM;
/// Side padding of a bottom strip tab, wide enough for the tab to read as a pill.
const DRAWER_TAB_PADDING: f32 = 8.0;

impl<M: Clone + Send + 'static> Panels<M> {
    /// Fills the left and bottom slots (and the overlay) of `slots`. A slot with no registered
    /// panel is left alone, so it is not drawn and keeps its default extent. `wrap`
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

    /// One slot: the docked area and the edge strip, the strip on the window side. The bottom
    /// slot is the strip alone: its panels float as the overlay.
    fn slot_view<'a>(&'a self, plan: &SlotPlan, wrap: fn(Message) -> M) -> Element<'a, M> {
        let strip = (!plan.tabs.is_empty()).then(|| self.strip(plan, wrap));
        match plan.slot {
            Slot::Left => {
                let docked = (!plan.docked.is_empty()).then(|| self.docked_area(plan, wrap));
                let left = row(strip.into_iter().chain(docked)).height(Length::Fill);
                // Always wrapped, so opening the drawer keeps the widget state of the panels.
                let area = mouse_area(left);
                // The pointer reaching the left slot from the bottom strip leaves the drawer the
                // pointer opened from a tab, as reaching the workspace behind it does.
                if self.dock.drawer().is_some() {
                    area.on_enter(wrap(Message::OverlayLeft)).into()
                } else {
                    area.into()
                }
            }
            Slot::Bottom => column(strip).width(Length::Fill).into(),
        }
    }

    /// The left slot's persistent area: the docked panels stacked, and the resize handle. A press
    /// inside a panel gives it the keyboard, as in the overlay.
    fn docked_area<'a>(&'a self, plan: &SlotPlan, wrap: fn(Message) -> M) -> Element<'a, M> {
        let frames = plan
            .docked
            .iter()
            .filter_map(|id| self.host_ref(id))
            .map(|host| {
                let frame = self.frame(host, true, wrap);
                Element::from(press_observer(
                    frame,
                    wrap(Message::PanelPressed(host.id())),
                ))
            });
        container(with_handle(column(frames), plan.slot, true, wrap))
            .width(plan.size)
            .height(Length::Fill)
            .into()
    }

    /// The edge strip with one tab per non-docked panel; the bottom one has a tab per panel.
    fn strip<'a>(&'a self, plan: &SlotPlan, wrap: fn(Message) -> M) -> Element<'a, M> {
        let rail = plan
            .rail_hover_panel()
            .and_then(|id| self.host_ref(id))
            .map(|host| hover_rail(plan, host, wrap));
        if let Some(rail) = rail {
            return rail;
        }
        let tabs = plan
            .tabs
            .iter()
            .filter_map(|tab| Some((plan.drawn(tab), self.host_ref(&tab.id)?)))
            .map(|(tab, host)| tab_button(plan.slot, &tab, host, plan.labelled(), wrap));
        match plan.slot {
            Slot::Left => container(column(tabs).spacing(PADDING))
                .width(plan.strip_thickness())
                .height(Length::Fill)
                .padding(2.0)
                .style(style::panel)
                .into(),
            Slot::Bottom => container(
                row(tabs)
                    .spacing(style::SPACE_SM)
                    .push(focus_report(self.quick_area(wrap), move |focused| {
                        wrap(Message::QuickFocused(focused))
                    }))
                    .align_y(Alignment::Center),
            )
            .width(Length::Fill)
            .height(plan.strip_thickness())
            .padding(2.0)
            .style(style::panel)
            .into(),
        }
    }

    /// The rest of the bottom strip after the tabs: the quick actions of the active tab, behind a
    /// separator, then the blank end that leaves the drawer the pointer opened. Actions that
    /// [scroll](QuickLayout::Scroll) sideways when they do not fit leave the whole free width to
    /// the blank end; actions that [fill](QuickLayout::Fill) take it and leave a small blank end.
    /// A panel without quick actions leaves only the blank end.
    fn quick_area<'a>(&'a self, wrap: fn(Message) -> M) -> Element<'a, M> {
        let Some(host) = self.dock.active_drawer().and_then(|id| self.host_ref(id)) else {
            return leave_area(wrap, Length::Fill);
        };
        let gap = Padding::ZERO.left(style::SPACE_SM);
        let scrolling = move |actions: Element<'a, M>, width: Length| {
            let rail = scrollable::Scrollbar::new().width(3.0).scroller_width(3.0);
            style::scroll(
                container(actions)
                    .width(width)
                    .padding(gap)
                    .center_y(Length::Fill),
            )
            .direction(scrollable::Direction::Horizontal(rail))
            .height(Length::Fill)
        };
        match host.quick_layout() {
            QuickLayout::Scroll => {
                let Some(actions) = host.quick_actions() else {
                    return leave_area(wrap, Length::Fill);
                };
                row![
                    separator(),
                    scrolling(actions, Length::Shrink),
                    leave_area(wrap, Length::Fill),
                ]
                .into()
            }
            QuickLayout::Fill { min_width } => {
                if host.quick_actions().is_none() {
                    return leave_area(wrap, Length::Fill);
                }
                let area = responsive(move |size| {
                    let actions = host.quick_actions().unwrap_or_else(|| space().into());
                    if size.width < min_width {
                        scrolling(actions, Length::Fixed(min_width + style::SPACE_SM)).into()
                    } else {
                        container(actions)
                            .width(Length::Fill)
                            .padding(gap)
                            .center_y(Length::Fill)
                            .clip(true)
                            .into()
                    }
                });
                row![
                    separator(),
                    area,
                    leave_area(wrap, Length::Fixed(style::SPACE_MD)),
                ]
                .into()
            }
        }
    }

    /// The overlay for the slot's open auto-hide panel (the bottom slot's drawer included): a
    /// backdrop that closes it when clicked (and tells when the pointer leaves the panel) and
    /// the panel anchored to the slot's edge of the workspace, with the divider of the docked
    /// area. A press inside the panel focuses it, which keeps an overlay the pointer opened.
    fn overlay_view<'a>(
        &'a self,
        plan: &SlotPlan,
        wrap: fn(Message) -> M,
    ) -> Option<Element<'a, M>> {
        let host = self.host_ref(plan.overlay.as_ref()?)?;
        let panel = container(with_handle(
            self.frame(host, false, wrap),
            plan.slot,
            !plan.expanded,
            wrap,
        ))
        .style(style::panel);
        let panel = match plan.slot {
            Slot::Left => panel.width(plan.size).height(Length::Fill),
            Slot::Bottom if plan.expanded => panel.width(Length::Fill).height(Length::Fill),
            Slot::Bottom => panel.width(Length::Fill).height(plan.size),
        };
        let panel = press_observer(panel, wrap(Message::PanelPressed(host.id())));
        let anchored = match plan.slot {
            Slot::Left => container(panel).align_x(alignment::Horizontal::Left),
            Slot::Bottom => container(panel).align_y(alignment::Vertical::Bottom),
        }
        .width(Length::Fill)
        .height(Length::Fill);
        let backdrop = mouse_area(fill(space::horizontal()))
            .on_press(wrap(Message::DismissOverlay))
            .on_enter(wrap(Message::OverlayLeft));
        Some(stack![backdrop, anchored].into())
    }

    /// A panel's header (title, pin and collapse buttons, or the drawer's close button) above
    /// its content.
    fn frame<'a>(
        &'a self,
        host: &'a dyn PanelHost<M>,
        docked: bool,
        wrap: fn(Message) -> M,
    ) -> Element<'a, M> {
        let id = host.id();
        let focused = self.dock.focus() == Some(&id);
        let mut header = DrawerHeader::new(host.title()).focused(focused);
        if let Some(actions) = host.header_actions() {
            header = header.lead(actions);
        }
        header = if self.dock.slot_of(&id) == Some(Slot::Bottom) {
            if host.offers_close_on_action() {
                let target = id.clone();
                header = header.toggle(
                    strings::DRAWER_CLOSE_ON_ACTION,
                    self.dock.close_on_action(&id),
                    move |_| wrap(Message::ToggleCloseOnAction(target.clone())),
                );
            }
            header
                .expand(
                    self.dock.is_expanded(&id),
                    wrap(Message::ToggleExpanded(id.clone())),
                )
                .close(strings::DRAWER_CLOSE, wrap(Message::CloseDrawer))
        } else {
            let close_label = if docked {
                strings::PANEL_COLLAPSE
            } else {
                strings::PANEL_HIDE
            };
            if !host.owns_pin() {
                header = header.trail(pin_button(
                    self.dock.is_pinned(&id),
                    wrap(Message::TogglePinned(id.clone())),
                ));
            }
            header.close(close_label, wrap(Message::ToggleCollapsed(id)))
        };

        let framed = container(
            column![
                header,
                container(host.view())
                    .padding(PADDING)
                    .width(Length::Fill)
                    .height(Length::Fill),
            ]
            .width(Length::Fill)
            .height(Length::Fill),
        )
        .width(Length::Fill)
        .height(Length::Fill)
        .style(style::panel);
        // Under the panel: only a press that no control, row or field above took gets here,
        // and none reaches it where the content shows a pointer of its own.
        let blank =
            mouse_area(fill(space::horizontal())).on_press(wrap(Message::EmptyPressed(host.id())));
        stack![blank, framed].into()
    }
}

/// Makes `content` take all the space its parent offers.
fn fill<'a, M: 'a>(content: impl Into<Element<'a, M>>) -> Element<'a, M> {
    container(content)
        .width(Length::Fill)
        .height(Length::Fill)
        .into()
}

/// The pin button of a panel header. It shows the panel's state, not the action: a marker and a
/// word (so it reads without color), with the full sentence as its name and tooltip.
fn pin_button<'a, M: Clone + 'a>(pinned: bool, message: M) -> Element<'a, M> {
    let (face, name) = if pinned {
        (strings::PANEL_PINNED_FACE, strings::PANEL_PINNED_NAME)
    } else {
        (strings::PANEL_AUTO_HIDE_FACE, strings::PANEL_AUTO_HIDE_NAME)
    };
    named_icon_button(face, name, Some(message))
        .size(TAB_TEXT_SIZE)
        .padding([1.0, PADDING])
        .style(ButtonKind::Header.style())
        .into()
}

/// Whether an edge tab is emphasised: its panel is open as the overlay or the drawer, or
/// collapsed from the docked area. The bar under the tab says the same as the fill, so it reads
/// without color.
fn stands_out(tab: &Tab) -> bool {
    tab.open || tab.kind == TabKind::Collapsed
}

/// An edge tab: the panel's icon, its title as the name of the control (hover tooltip, and a tip
/// while the tab has keyboard focus), and the title drawn beside the icon when `labelled`. A
/// drawer tab shows the title only, filled with the accent color while it is the active one.
fn tab_button<'a, M: Clone + Send + 'static>(
    slot: Slot,
    tab: &Tab,
    host: &'a dyn PanelHost<M>,
    labelled: bool,
    wrap: fn(Message) -> M,
) -> Element<'a, M> {
    let stands_out = stands_out(tab);
    let drawer = tab.kind == TabKind::Drawer;
    let active = tab.active;
    let position = match slot {
        Slot::Left => tooltip::Position::Right,
        Slot::Bottom => tooltip::Position::Top,
    };
    let control = named_icon_button(
        if drawer { "" } else { host.icon() },
        host.title(),
        Some(wrap(Message::TabClicked(tab.id.clone()))),
    )
    .labelled(labelled)
    .size(TAB_TEXT_SIZE)
    .padding(match slot {
        Slot::Left => [1.0, PADDING],
        // The strip is a fixed height: only the side padding is the tab strip's.
        Slot::Bottom => [1.0, DRAWER_TAB_PADDING],
    })
    .width(Length::Shrink)
    .position(position);
    let button = if drawer {
        let control = control.style(move |theme, status| style::drawer_tab(theme, status, active));
        underlined_fit(control, active)
    } else {
        let control = control.style(if stands_out {
            ButtonKind::Primary.style()
        } else {
            ButtonKind::Secondary.style()
        });
        underlined(control, stands_out)
    };
    // Pointing at a tab that auto-hides opens its panel as the overlay.
    if tab.kind == TabKind::Collapsed {
        button
    } else {
        let area = mouse_area(button).on_enter(wrap(Message::TabHovered(tab.id.clone())));
        if drawer {
            area.on_right_press(wrap(Message::TabActivated(tab.id.clone())))
                .into()
        } else {
            area.into()
        }
    }
}

/// The 1 px rule between the last tab and the quick actions.
fn separator<'a, M: 'a>() -> Element<'a, M> {
    container(space())
        .width(1.0)
        .height(Length::Fill)
        .style(|theme: &Theme| container::Style {
            background: Some(Derived::border(theme).into()),
            ..container::Style::default()
        })
        .into()
}

/// The blank end of the bottom strip: the pointer reaching it leaves the drawer the pointer
/// opened from a tab, as reaching the workspace behind it does.
fn leave_area<'a, M: Clone + 'a>(wrap: fn(Message) -> M, width: Length) -> Element<'a, M> {
    mouse_area(space().width(width).height(Length::Fill))
        .on_enter(wrap(Message::OverlayLeft))
        .into()
}

/// The strip of a lone unpinned panel: blank, and the pointer reaching any part of it opens the
/// panel as the overlay, as does a press. One keyboard stop remains, named after the panel; it
/// has no hover tip because the panel is opening anyway.
fn hover_rail<'a, M: Clone + Send + 'static>(
    plan: &SlotPlan,
    host: &'a dyn PanelHost<M>,
    wrap: fn(Message) -> M,
) -> Element<'a, M> {
    let id = host.id();
    let open = plan.overlay.as_ref() == Some(&id) && !plan.quiet;
    let clicked = wrap(Message::TabClicked(id.clone()));
    let stop = key_button(space().width(Length::Fill).height(Length::Fill))
        .width(Length::Fill)
        .height(Length::Fill)
        .style(ButtonKind::Ghost.style())
        .on_press(clicked.clone());
    let stop = focus_tip(
        stop,
        ControlName {
            glyph: String::new(),
            name: host.title().to_owned(),
            labelled: false,
        },
        tooltip::Position::Right,
    );
    let rail = container(underlined(stop, open))
        .width(plan.strip_thickness())
        .height(Length::Fill)
        .padding(2.0)
        .style(style::panel);
    mouse_area(rail)
        .on_enter(wrap(Message::TabHovered(id)))
        .on_press(clicked)
        .into()
}

/// The 1 px line drawn in the middle of a resize handle.
fn divider_line(theme: &Theme) -> container::Style {
    container::Style {
        background: Some(Derived::border(theme).into()),
        ..container::Style::default()
    }
}

/// `content` filling the space beside the resize handle at the slot's inner edge. A handle that
/// is not `resizable` keeps its place and its line but does not react to the pointer.
fn with_handle<'a, M: Clone + 'a>(
    content: impl Into<Element<'a, M>>,
    slot: Slot,
    resizable: bool,
    wrap: fn(Message) -> M,
) -> Element<'a, M> {
    let handle = resize_handle(slot, resizable, wrap);
    match slot {
        Slot::Left => row![fill(content), handle]
            .width(Length::Fill)
            .height(Length::Fill)
            .into(),
        Slot::Bottom => column![handle, fill(content)]
            .width(Length::Fill)
            .height(Length::Fill)
            .into(),
    }
}

/// The draggable strip between a docked area and the workspace.
fn resize_handle<'a, M: Clone + 'a>(
    slot: Slot,
    resizable: bool,
    wrap: fn(Message) -> M,
) -> Element<'a, M> {
    let (bar, cursor) = match slot {
        Slot::Left => (
            container(
                container(space::vertical())
                    .width(style::BORDER)
                    .height(Length::Fill)
                    .style(divider_line),
            )
            .align_x(alignment::Horizontal::Center)
            .width(HANDLE_THICKNESS)
            .height(Length::Fill),
            mouse::Interaction::ResizingHorizontally,
        ),
        Slot::Bottom => (
            container(
                container(space::horizontal())
                    .width(Length::Fill)
                    .height(style::BORDER)
                    .style(divider_line),
            )
            .align_y(alignment::Vertical::Center)
            .width(Length::Fill)
            .height(HANDLE_THICKNESS),
            mouse::Interaction::ResizingVertically,
        ),
    };
    if !resizable {
        return bar.into();
    }
    mouse_area(bar)
        .on_press(wrap(Message::ResizeStarted(slot)))
        .interaction(cursor)
        .into()
}

#[cfg(test)]
mod tests {
    use iced::Point;
    use iced::widget::text;

    use super::*;
    use crate::panels::focus_probe::Probe;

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

    /// A bottom panel whose quick actions are many wide buttons.
    struct Quick(&'static str);

    impl PanelHost<Message> for Quick {
        fn id(&self) -> PanelId {
            PanelId::new(self.0)
        }
        fn title(&self) -> &str {
            self.0
        }
        fn icon(&self) -> &str {
            "Q"
        }
        fn slots(&self) -> &[Slot] {
            &Slot::ALL
        }
        fn view(&self) -> Element<'_, Message> {
            space::horizontal().into()
        }
        fn quick_actions(&self) -> Option<Element<'_, Message>> {
            let buttons = (0..40).map(|_| {
                named_icon_button("Q", "Quick action", Some(Message::CloseDrawer))
                    .width(60.0)
                    .into()
            });
            Some(row(buttons).spacing(2.0).into())
        }
    }

    fn debug(rows: Vec<Vec<Message>>) -> Vec<String> {
        rows.into_iter()
            .map(|messages| format!("{messages:?}"))
            .collect()
    }

    /// Tab reaches every button of the panel chrome and Enter or Space presses it: the pin and
    /// collapse buttons of a docked panel's header, the close button of the open drawer and
    /// every bottom tab.
    #[test]
    fn the_header_buttons_and_edge_tabs_are_reached_by_tab_and_pressed_by_enter_and_space() {
        use iced::keyboard::key::Named;

        let mut panels = Panels::<Message>::default();
        panels.register(Blank("tree"), Slot::Left).expect("left");
        panels.register(Blank("log"), Slot::Bottom).expect("bottom");
        panels.register(Blank("cmd"), Slot::Bottom).expect("bottom");
        let _ = panels.update(Message::TabClicked(PanelId::new("log")));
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
            assert_eq!(
                pressed,
                [
                    "[TabClicked(PanelId(\"log\"))]",
                    "[TabClicked(PanelId(\"cmd\"))]"
                ],
                "{key:?}"
            );

            let drawer = slots.overlay.take().expect("the open drawer floats");
            let pressed = debug(Probe::new(drawer).activate_each(key));
            assert_eq!(
                pressed,
                ["[ToggleExpanded(PanelId(\"log\"))]", "[CloseDrawer]"],
                "{key:?}"
            );

            // `fill_slots` made fresh elements for the next key.
            slots = layout::Slots::default();
            panels.fill_slots(&mut slots, |message| message);
        }
    }

    /// A bottom panel that offers the Close on action switch.
    struct Closing(&'static str);

    impl PanelHost<Message> for Closing {
        fn id(&self) -> PanelId {
            PanelId::new(self.0)
        }
        fn title(&self) -> &str {
            self.0
        }
        fn icon(&self) -> &str {
            "C"
        }
        fn slots(&self) -> &[Slot] {
            &[Slot::Bottom]
        }
        fn view(&self) -> Element<'_, Message> {
            space::horizontal().into()
        }
        fn offers_close_on_action(&self) -> bool {
            true
        }
    }

    /// The drawer header holds the Close on action switch before Close only for a panel that offers
    /// it, and the switch is reached by Tab and pressed by Space.
    #[test]
    fn the_drawer_header_has_the_close_on_action_switch_only_for_a_panel_that_offers_it() {
        use iced::keyboard::key::Named;

        let mut panels = Panels::<Message>::default();
        panels
            .register(Closing("send"), Slot::Bottom)
            .expect("bottom");
        panels.register(Blank("log"), Slot::Bottom).expect("bottom");
        let pressed = |panels: &mut Panels<Message>, drawer: &str| {
            let _ = panels.update(Message::TabClicked(PanelId::new(drawer)));
            let mut slots = layout::Slots::default();
            panels.fill_slots(&mut slots, |message| message);
            let drawer = slots.overlay.take().expect("the open drawer floats");
            debug(Probe::new(drawer).activate_each(Named::Space))
        };

        assert_eq!(
            pressed(&mut panels, "send"),
            [
                "[ToggleCloseOnAction(PanelId(\"send\"))]",
                "[ToggleExpanded(PanelId(\"send\"))]",
                "[CloseDrawer]"
            ]
        );
        assert_eq!(
            pressed(&mut panels, "log"),
            ["[ToggleExpanded(PanelId(\"log\"))]", "[CloseDrawer]"]
        );
    }

    /// Every bottom drawer header holds one expand control, between its own controls and Close;
    /// a docked panel has none.
    #[test]
    fn every_drawer_header_has_one_expand_control_before_close_and_a_docked_panel_none() {
        use crate::widgets::annotated::probe::collect;
        use iced::keyboard::key::Named;

        let mut panels = Panels::<Message>::default();
        panels.register(Blank("tree"), Slot::Left).expect("left");
        panels
            .register(Closing("send"), Slot::Bottom)
            .expect("bottom");
        panels
            .register(Acting("scripts"), Slot::Bottom)
            .expect("bottom");
        panels.register(Blank("log"), Slot::Bottom).expect("bottom");
        let expand_names = |view: Element<'_, Message>| {
            collect::<ControlName, Message>(view)
                .into_iter()
                .filter(|control| {
                    [strings::DRAWER_EXPAND, strings::DRAWER_COLLAPSE]
                        .contains(&control.name.as_str())
                })
                .count()
        };

        let tree = slots_of(&panels).left.expect("the docked panel");
        assert_eq!(expand_names(tree), 0);

        for drawer in ["send", "scripts", "log"] {
            let _ = panels.update(Message::TabClicked(PanelId::new(drawer)));
            let view = slots_of(&panels).overlay.expect("the open drawer");
            assert_eq!(expand_names(view), 1, "{drawer}");

            let view = slots_of(&panels).overlay.expect("the open drawer");
            let pressed = debug(Probe::new(view).activate_each(Named::Space));
            let at = |wanted: String| pressed.iter().position(|press| *press == wanted);
            let expand = at(format!("[ToggleExpanded(PanelId(\"{drawer}\"))]"));
            let close = at("[CloseDrawer]".to_owned());
            assert!(expand < close && expand.is_some(), "{drawer}: {pressed:?}");
        }
    }

    #[test]
    fn the_expand_control_is_named_for_the_action_it_takes() {
        use crate::widgets::annotated::probe::collect;

        let mut panels = drawer_panels();
        let _ = panels.update(Message::TabClicked(PanelId::new("log")));
        let names = |panels: &Panels<Message>| {
            collect::<ControlName, Message>(slots_of(panels).overlay.expect("the open drawer"))
                .into_iter()
                .map(|control| control.name)
                .collect::<Vec<_>>()
        };

        assert_eq!(names(&panels), [strings::DRAWER_EXPAND]);

        let _ = panels.update(Message::ToggleExpanded(PanelId::new("log")));
        assert_eq!(names(&panels), [strings::DRAWER_COLLAPSE]);
    }

    /// Panels `tree` (left, collapsed to an edge tab) and `log` (bottom, a closed drawer tab).
    fn collapsed_panels() -> Panels<Message> {
        let mut panels = Panels::<Message>::default();
        panels.register(Blank("tree"), Slot::Left).expect("left");
        panels.register(Blank("log"), Slot::Bottom).expect("bottom");
        let _ = panels.update(Message::ToggleCollapsed(PanelId::new("tree")));
        panels
    }

    /// The name of every control in each edge strip: `(left, bottom)`.
    fn strip_names(panels: &Panels<Message>) -> [Vec<ControlName>; 2] {
        use crate::widgets::annotated::probe::collect;

        let mut slots = layout::Slots::default();
        panels.fill_slots(&mut slots, |message| message);
        let names = |slot: Option<Element<'_, Message>>| {
            collect::<ControlName, Message>(slot.expect("a strip"))
        };
        [names(slots.left.take()), names(slots.bottom.take())]
    }

    fn name(glyph: &str, name: &str, labelled: bool) -> ControlName {
        ControlName {
            glyph: glyph.to_owned(),
            name: name.to_owned(),
            labelled,
        }
    }

    #[test]
    fn every_edge_tab_carries_its_panel_title_as_its_name() {
        let panels = collapsed_panels();

        let [left, bottom] = strip_names(&panels);

        // The left strip is icon only by default, the bottom one shows the title alone.
        assert_eq!(left, [name("B", "tree", false)]);
        assert_eq!(bottom, [name("", "log", true)]);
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
                active: false,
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
    fn a_drawer_tab_has_no_marker_and_a_bar_exactly_when_it_is_active() {
        use crate::widgets::selection_cue::Shape::Bar;
        use crate::widgets::selection_cue::probe::cues;

        let host = Blank("log");
        let cue = |open, active| {
            let tab = Tab {
                id: host.id(),
                kind: TabKind::Drawer,
                open,
                active,
            };
            cues(tab_button(Slot::Bottom, &tab, &host, true, |message| {
                message
            }))
        };

        assert_eq!(cue(false, false), [(Bar, false)]);
        assert_eq!(cue(false, true), [(Bar, true)]);
        assert_eq!(cue(true, true), [(Bar, true)]);
        assert_eq!(
            cue(true, false),
            [(Bar, false)],
            "opening alone is not active"
        );
    }

    #[test]
    fn the_open_drawer_floats_over_the_workspace_and_leaves_the_bottom_strip_height_alone() {
        let mut panels = Panels::<Message>::default();
        panels.register(Blank("log"), Slot::Bottom).expect("bottom");
        let fill = |panels: &Panels<Message>| {
            let mut slots = layout::Slots::default();
            panels.fill_slots(&mut slots, |message| message);
            (
                slots.bottom.is_some(),
                slots.extents.bottom,
                slots.overlay.is_some(),
            )
        };
        let strip = super::super::dock::STRIP_THICKNESS;

        assert_eq!(fill(&panels), (true, strip, false));

        let _ = panels.update(Message::TabClicked(PanelId::new("log")));
        assert_eq!(
            fill(&panels),
            (true, strip, true),
            "the workspace is not shrunk"
        );

        let height = panels.dock().layout().bottom.size;
        let _ = panels.update(Message::ResizeDivider(super::super::Heading::Up));
        assert_eq!(fill(&panels), (true, strip, true));
        assert_eq!(
            panels.dock().plan(Slot::Bottom).size,
            height + super::super::RESIZE_STEP,
            "the floating drawer is still resized"
        );

        let _ = panels.update(Message::CloseDrawer);
        assert_eq!(fill(&panels), (true, strip, false));
    }

    fn pin_name(pinned: bool) -> ControlName {
        use crate::widgets::annotated::probe::collect;

        let mut names = collect::<ControlName, Message>(pin_button(pinned, Message::CloseDrawer));
        assert_eq!(names.len(), 1);
        names.remove(0)
    }

    #[test]
    fn the_pin_button_names_and_shows_its_state_in_words_not_only_color() {
        let (pinned, unpinned) = (pin_name(true), pin_name(false));

        assert_ne!(pinned.name, unpinned.name);
        assert_ne!(pinned.glyph, unpinned.glyph);
        assert_eq!(pinned.glyph, strings::PANEL_PINNED_FACE);
        assert_eq!(unpinned.glyph, strings::PANEL_AUTO_HIDE_FACE);
        assert!(pinned.glyph.chars().any(char::is_alphabetic), "a word");
        assert!(pinned.glyph.starts_with('['), "and a marker shape");
    }

    #[test]
    fn a_panel_header_shows_the_state_of_its_panel_on_the_pin_button() {
        use crate::widgets::annotated::probe::collect;

        let mut panels = Panels::<Message>::default();
        panels.register(Blank("tree"), Slot::Left).expect("left");
        let pin_faces = |panels: &Panels<Message>| {
            let mut slots = layout::Slots::default();
            panels.fill_slots(&mut slots, |message| message);
            let element = slots.overlay.or(slots.left).expect("a panel");
            collect::<ControlName, Message>(element)
                .into_iter()
                .map(|name| name.glyph)
                .filter(|glyph| glyph.starts_with('['))
                .collect::<Vec<_>>()
        };

        assert_eq!(pin_faces(&panels), [strings::PANEL_PINNED_FACE]);

        let _ = panels.update(Message::TogglePinned(PanelId::new("tree")));
        assert_eq!(pin_faces(&panels), [strings::PANEL_AUTO_HIDE_FACE]);
    }

    /// A panel that draws its own pin button.
    struct OwnsPin(&'static str);

    impl PanelHost<Message> for OwnsPin {
        fn id(&self) -> PanelId {
            PanelId::new(self.0)
        }
        fn title(&self) -> &str {
            self.0
        }
        fn icon(&self) -> &str {
            "O"
        }
        fn slots(&self) -> &[Slot] {
            &Slot::ALL
        }
        fn view(&self) -> Element<'_, Message> {
            space::horizontal().into()
        }
        fn owns_pin(&self) -> bool {
            true
        }
    }

    /// The pin faces and the number of header buttons of the docked panel in the left slot.
    fn header_of(host: impl PanelHost<Message> + 'static) -> (Vec<String>, usize) {
        use crate::widgets::annotated::probe::collect;

        let mut panels = Panels::<Message>::default();
        panels.register(host, Slot::Left).expect("left");
        let element = slots_of(&panels).left.expect("a docked panel");
        let faces = collect::<ControlName, Message>(element)
            .into_iter()
            .map(|name| name.glyph)
            .filter(|glyph| glyph.starts_with('['))
            .collect();
        let element = slots_of(&panels).left.expect("a docked panel");
        (faces, Probe::new(element).focusable_count())
    }

    #[test]
    fn a_panel_that_owns_its_pin_gets_no_pin_in_the_dock_header_but_keeps_collapse() {
        let (faces, buttons) = header_of(Blank("plain"));
        assert_eq!(faces, [strings::PANEL_PINNED_FACE]);
        assert_eq!(buttons, 2, "pin and collapse");

        let (faces, buttons) = header_of(OwnsPin("own"));
        assert!(faces.is_empty(), "{faces:?}");
        assert_eq!(buttons, 1, "collapse only");
    }

    /// Panel `tree`, unpinned and open as the overlay.
    fn open_overlay_panels() -> Panels<Message> {
        let mut panels = Panels::<Message>::default();
        panels.register(Blank("tree"), Slot::Left).expect("left");
        let _ = panels.update(Message::TogglePinned(PanelId::new("tree")));
        panels
    }

    fn slots_of(panels: &Panels<Message>) -> layout::Slots<'_, Message> {
        let mut slots = layout::Slots::default();
        panels.fill_slots(&mut slots, |message| message);
        slots
    }

    fn pointer(x: f32, y: f32) -> (iced::Event, Point) {
        (
            iced::Event::Mouse(mouse::Event::CursorMoved {
                position: Point::new(x, y),
            }),
            Point::new(x, y),
        )
    }

    fn press() -> iced::Event {
        iced::Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left))
    }

    #[test]
    fn the_pointer_reaching_an_auto_hide_tab_hovers_it_and_a_pinned_tab_is_silent() {
        let panels = open_overlay_panels();
        let mut strip = Probe::new(slots_of(&panels).left.take().expect("strip"));
        let (moved, at) = pointer(6.0, 13.0);

        let messages = debug(vec![strip.send_at(&[moved], at)]);

        assert_eq!(messages, ["[TabHovered(PanelId(\"tree\"))]"]);

        let collapsed = collapsed_panels();
        let mut pinned = Probe::new(slots_of(&collapsed).left.take().expect("strip"));
        let (moved, at) = pointer(13.0, 13.0);
        assert!(pinned.send_at(&[moved], at).is_empty());
    }

    fn release() -> iced::Event {
        iced::Event::Mouse(mouse::Event::ButtonReleased(mouse::Button::Left))
    }

    #[test]
    fn the_pointer_anywhere_on_the_unpinned_rail_hovers_the_panel_and_a_collapsed_rail_stays_silent()
     {
        let panels = open_overlay_panels();
        let collapsed = collapsed_panels();
        let strip = super::super::dock::STRIP_THICKNESS;
        assert_eq!(
            slots_of(&panels).extents.left * 2.0,
            strip,
            "half the strip"
        );
        assert_eq!(
            slots_of(&collapsed).extents.left,
            strip,
            "a collapsed tab keeps it"
        );

        // The rail is 13 wide and fills the 700 high window; 1 is inside its padding and 12.5
        // is its last half pixel.
        for (x, y) in [
            (6.0, 13.0),
            (6.0, 300.0),
            (6.0, 690.0),
            (1.0, 300.0),
            (12.5, 300.0),
        ] {
            let mut rail = Probe::new(slots_of(&panels).left.take().expect("rail"));
            let (moved, at) = pointer(x, y);
            assert_eq!(
                debug(vec![rail.send_at(&[moved], at)]),
                ["[TabHovered(PanelId(\"tree\"))]"],
                "({x}, {y})"
            );

            let mut pinned = Probe::new(slots_of(&collapsed).left.take().expect("strip"));
            let (moved, at) = pointer(x, y);
            assert!(pinned.send_at(&[moved], at).is_empty(), "({x}, {y})");
        }
    }

    #[test]
    fn a_press_on_the_unpinned_rail_clicks_the_panel_tab() {
        let panels = open_overlay_panels();

        for (x, y) in [(6.0, 300.0), (1.0, 300.0), (12.5, 300.0)] {
            let mut rail = Probe::new(slots_of(&panels).left.take().expect("rail"));
            let (moved, at) = pointer(x, y);
            let messages = debug(vec![rail.send_at(&[moved, press(), release()], at)]);
            assert!(
                messages.concat().contains("TabClicked(PanelId(\"tree\"))"),
                "({x}, {y}): {messages:?}"
            );
        }
    }

    #[test]
    fn the_unpinned_rail_shows_no_glyph_and_keeps_one_named_keyboard_stop() {
        use crate::widgets::annotated::probe::collect;

        let panels = open_overlay_panels();

        let named = collect::<ControlName, Message>(slots_of(&panels).left.take().expect("rail"));
        assert_eq!(
            named,
            [ControlName {
                glyph: String::new(),
                name: "tree".to_owned(),
                labelled: false,
            }]
        );
        let mut rail = Probe::new(slots_of(&panels).left.take().expect("rail"));
        assert_eq!(rail.focusable_count(), 1);
        let pressed = debug(rail.activate_each(iced::keyboard::key::Named::Enter));
        assert_eq!(pressed, ["[TabClicked(PanelId(\"tree\"))]"]);
    }

    #[test]
    fn the_pointer_is_over_the_backdrop_only_outside_the_overlay_panel() {
        let panels = open_overlay_panels();
        let mut overlay = Probe::new(slots_of(&panels).overlay.take().expect("overlay"));

        // Over the panel's own blank area and its divider: still inside the panel.
        for (x, y) in [(100.0, 300.0), (217.0, 300.0)] {
            let (moved, at) = pointer(x, y);
            assert!(
                overlay.send_at(&[moved], at).is_empty(),
                "({x}, {y}) is in the panel"
            );
        }

        let (moved, at) = pointer(500.0, 300.0);
        assert_eq!(
            debug(vec![overlay.send_at(&[moved], at)]),
            ["[OverlayLeft]"]
        );
    }

    #[test]
    fn a_press_inside_the_overlay_panel_is_reported_and_does_not_dismiss_it() {
        let panels = open_overlay_panels();
        let mut overlay = Probe::new(slots_of(&panels).overlay.take().expect("overlay"));

        let (moved, at) = pointer(100.0, 300.0);
        let inside = overlay.send_at(&[moved, press()], at);
        assert_eq!(
            debug(vec![inside]),
            ["[EmptyPressed(PanelId(\"tree\")), PanelPressed(PanelId(\"tree\"))]"]
        );

        // The divider takes the press for the resize and the panel still hears of it.
        let (moved, at) = pointer(217.0, 300.0);
        let handle = overlay.send_at(&[moved, press()], at);
        assert_eq!(
            debug(vec![handle]),
            ["[ResizeStarted(Left), PanelPressed(PanelId(\"tree\"))]"]
        );

        let (moved, at) = pointer(500.0, 300.0);
        let outside = overlay.send_at(&[moved, press()], at);
        assert!(
            debug(vec![outside]).concat().contains("DismissOverlay"),
            "a press outside still dismisses"
        );
    }

    #[test]
    fn a_left_or_right_press_inside_a_docked_panel_is_reported() {
        let mut panels = Panels::<Message>::default();
        panels.register(Blank("tree"), Slot::Left).expect("left");
        let right = iced::Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Right));

        // Only the left press on blank space is an empty click.
        for (event, expected) in [
            (
                press(),
                "[EmptyPressed(PanelId(\"tree\")), PanelPressed(PanelId(\"tree\"))]",
            ),
            (right, "[PanelPressed(PanelId(\"tree\"))]"),
        ] {
            let mut docked = Probe::new(slots_of(&panels).left.take().expect("docked"));
            let (moved, at) = pointer(100.0, 300.0);
            assert_eq!(debug(vec![docked.send_at(&[moved, event], at)]), [expected]);
        }
    }

    #[test]
    fn after_a_blur_no_bottom_tab_carries_its_bar_until_one_is_used() {
        use crate::panels::BlurCause;
        use crate::widgets::selection_cue::Shape::Bar;
        use crate::widgets::selection_cue::probe::flags;

        let lit = |panels: &Panels<Message>| {
            flags(slots_of(panels).bottom.take().expect("strip"), Bar).contains(&true)
        };
        for cause in [BlurCause::WindowUnfocus, BlurCause::EmptyClick] {
            let mut panels = drawer_panels();
            let _ = panels.update(Message::TabClicked(PanelId::new("log")));
            assert!(lit(&panels), "baseline");

            let _ = panels.blur(cause, None);
            assert!(!lit(&panels), "{cause:?}");

            let _ = panels.update(Message::TabActivated(PanelId::new("cmd")));
            assert!(lit(&panels), "{cause:?}: using a tab lights it");
        }
    }

    /// A panel whose content is a button over its top left corner.
    struct Busy(&'static str);

    impl PanelHost<Message> for Busy {
        fn id(&self) -> PanelId {
            PanelId::new(self.0)
        }
        fn title(&self) -> &str {
            self.0
        }
        fn icon(&self) -> &str {
            "U"
        }
        fn slots(&self) -> &[Slot] {
            &Slot::ALL
        }
        fn view(&self) -> Element<'_, Message> {
            iced::widget::column![
                iced::widget::button(text("act"))
                    .width(120.0)
                    .height(40.0)
                    .on_press(Message::FocusNext),
                iced::widget::text_input("", "").width(120.0),
            ]
            .into()
        }
    }

    #[test]
    fn a_press_on_a_control_or_a_field_of_a_panel_is_no_empty_click() {
        let mut panels = Panels::<Message>::default();
        panels.register(Busy("tree"), Slot::Left).expect("left");
        let pressed_at = |x, y| {
            let mut docked = Probe::new(slots_of(&panels).left.take().expect("docked"));
            let (moved, at) = pointer(x, y);
            // A button publishes on the release.
            debug(vec![docked.send_at(&[moved, press(), release()], at)]).concat()
        };

        let presses: Vec<String> = (0..160)
            .step_by(4)
            .map(|y| pressed_at(40.0, y as f32))
            .collect();
        let on_button: Vec<&String> = presses.iter().filter(|p| p.contains("FocusNext")).collect();
        assert!(!on_button.is_empty(), "the sweep reaches the button");
        assert!(
            on_button.iter().all(|p| !p.contains("EmptyPressed")),
            "{on_button:?}"
        );
        assert!(
            presses.iter().any(|p| p.contains("PanelPressed")
                && !p.contains("FocusNext")
                && !p.contains("EmptyPressed")),
            "the field takes its press: {presses:?}"
        );

        let blank = pressed_at(100.0, 400.0);
        assert!(blank.contains("EmptyPressed"), "{blank}");
    }

    /// Bottom panels `log` and `cmd`, both closed drawer tabs.
    fn drawer_panels() -> Panels<Message> {
        let mut panels = Panels::<Message>::default();
        panels.register(Blank("log"), Slot::Bottom).expect("bottom");
        panels.register(Blank("cmd"), Slot::Bottom).expect("bottom");
        panels
    }

    #[test]
    fn the_pointer_reaching_a_drawer_tab_hovers_it_and_the_blank_strip_end_leaves() {
        let panels = drawer_panels();
        let mut strip = Probe::new(slots_of(&panels).bottom.take().expect("strip"));

        // The strip is 26 high along the top of the probe window; 10 is inside the first tab.
        let (moved, at) = pointer(10.0, 13.0);
        assert_eq!(
            debug(vec![strip.send_at(&[moved], at)]),
            ["[TabHovered(PanelId(\"log\"))]"]
        );

        let (moved, at) = pointer(880.0, 13.0);
        assert_eq!(debug(vec![strip.send_at(&[moved], at)]), ["[OverlayLeft]"]);
    }

    #[test]
    fn a_right_press_on_a_drawer_tab_activates_it_and_a_left_press_still_clicks_it() {
        let panels = drawer_panels();
        let right = iced::Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Right));

        for (events, expected) in [
            (
                vec![right],
                "[TabHovered(PanelId(\"log\")), TabActivated(PanelId(\"log\"))]",
            ),
            (
                vec![press(), release()],
                "[TabHovered(PanelId(\"log\")), TabClicked(PanelId(\"log\"))]",
            ),
        ] {
            let mut strip = Probe::new(slots_of(&panels).bottom.take().expect("strip"));
            let (moved, at) = pointer(10.0, 13.0);
            let events = [vec![moved], events].concat();
            assert_eq!(debug(vec![strip.send_at(&events, at)]), [expected]);
        }
    }

    /// Bottom panels `log` (no quick actions) and `cmd` (wide ones), both closed.
    fn quick_panels() -> Panels<Message> {
        let mut panels = Panels::<Message>::default();
        panels.register(Blank("log"), Slot::Bottom).expect("bottom");
        panels.register(Quick("cmd"), Slot::Bottom).expect("bottom");
        panels
    }

    /// What a laid out bottom strip reports: the bounds of its focusables and its 1 px wide rules.
    #[derive(Default)]
    struct Laid {
        focusables: Vec<iced::Rectangle>,
        rules: Vec<iced::Rectangle>,
    }

    impl iced::advanced::widget::Operation for Laid {
        fn focusable(
            &mut self,
            _: Option<&iced::advanced::widget::Id>,
            bounds: iced::Rectangle,
            _: &mut dyn iced::advanced::widget::operation::focusable::Focusable,
        ) {
            self.focusables.push(bounds);
        }

        fn container(&mut self, _: Option<&iced::advanced::widget::Id>, bounds: iced::Rectangle) {
            if bounds.width == 1.0 {
                self.rules.push(bounds);
            }
        }

        fn traverse(
            &mut self,
            operate: &mut dyn FnMut(&mut dyn iced::advanced::widget::Operation),
        ) {
            operate(self);
        }
    }

    fn laid_out_strip(panels: &Panels<Message>) -> Laid {
        let strip = slots_of(panels).bottom.take().expect("a strip");
        let mut probe = Probe::sized(strip, iced::Size::new(900.0, 26.0));
        let mut laid = Laid::default();
        probe.operate(&mut laid);
        laid
    }

    #[test]
    fn drawer_tabs_are_apart_by_spacing_and_have_no_separator_between_them() {
        let mut panels = Panels::<Message>::default();
        for name in ["one", "two", "three"] {
            panels.register(Blank(name), Slot::Bottom).expect("bottom");
        }

        let laid = laid_out_strip(&panels);

        let [one, two, three] = laid.focusables[..] else {
            panic!("three tabs: {:?}", laid.focusables);
        };
        for (left, right) in [(one, two), (two, three)] {
            let gap = right.x - (left.x + left.width);
            assert!(gap >= style::SPACE_SM - 0.01, "tabs touch or crowd: {gap}");
        }
        assert!(laid.rules.is_empty(), "{:?}", laid.rules);
    }

    /// A bottom panel whose one quick action is a text box of the given width and layout.
    struct Boxed {
        layout: QuickLayout,
        width: Length,
    }

    impl PanelHost<Message> for Boxed {
        fn id(&self) -> PanelId {
            PanelId::new("boxed")
        }
        fn title(&self) -> &str {
            "boxed"
        }
        fn icon(&self) -> &str {
            "B"
        }
        fn slots(&self) -> &[Slot] {
            &[Slot::Bottom]
        }
        fn view(&self) -> Element<'_, Message> {
            space::horizontal().into()
        }
        fn quick_actions(&self) -> Option<Element<'_, Message>> {
            Some(
                iced::widget::text_input("", "")
                    .on_input(|_| Message::CloseDrawer)
                    .width(self.width)
                    .into(),
            )
        }
        fn quick_layout(&self) -> QuickLayout {
            self.layout
        }
    }

    /// The tab and the text box of a `Boxed` strip `width` wide: their bounds.
    fn boxed_strip(layout: QuickLayout, field: Length, width: f32) -> [iced::Rectangle; 2] {
        let mut panels = Panels::<Message>::default();
        panels
            .register(
                Boxed {
                    layout,
                    width: field,
                },
                Slot::Bottom,
            )
            .expect("bottom");
        let strip = slots_of(&panels).bottom.take().expect("a strip");
        let mut probe = Probe::sized(strip, iced::Size::new(width, 26.0));
        let mut laid = Laid::default();
        probe.operate(&mut laid);
        let [tab, field] = laid.focusables[..] else {
            panic!(
                "the tab and the box are both reachable: {:?}",
                laid.focusables
            );
        };
        [tab, field]
    }

    #[test]
    fn a_filling_quick_area_gives_the_box_the_free_width_and_a_scrolling_one_keeps_its_own() {
        let [tab, filled] =
            boxed_strip(QuickLayout::Fill { min_width: 200.0 }, Length::Fill, 900.0);
        assert!(filled.x > tab.x + tab.width, "after the tab");
        assert!(filled.width > 450.0, "more than half the strip: {filled:?}");
        let blank_end = style::SPACE_MD + 2.0;
        assert!(
            (900.0 - (filled.x + filled.width) - blank_end).abs() < 1.0,
            "ends where the small blank end starts: {filled:?}"
        );

        let [_, kept] = boxed_strip(QuickLayout::Scroll, Length::Fixed(120.0), 900.0);
        assert_eq!(kept.width, 120.0);
    }

    #[test]
    fn the_quick_actions_keep_a_gap_after_the_rule_in_both_layouts() {
        let gap_after_rule = |layout: QuickLayout, width: f32| {
            let mut panels = Panels::<Message>::default();
            panels
                .register(
                    Boxed {
                        layout,
                        width: Length::Fixed(120.0),
                    },
                    Slot::Bottom,
                )
                .expect("bottom");
            let strip = slots_of(&panels).bottom.take().expect("a strip");
            let mut probe = Probe::sized(strip, iced::Size::new(width, 26.0));
            let mut laid = Laid::default();
            probe.operate(&mut laid);
            let [rule] = laid.rules[..] else {
                panic!("one rule: {:?}", laid.rules);
            };
            let [_, field] = laid.focusables[..] else {
                panic!("the tab and the box: {:?}", laid.focusables);
            };
            field.x - (rule.x + rule.width)
        };
        for (layout, width) in [
            (QuickLayout::Scroll, 900.0),
            (QuickLayout::Fill { min_width: 200.0 }, 900.0),
            (QuickLayout::Fill { min_width: 200.0 }, 240.0),
        ] {
            let gap = gap_after_rule(layout, width);
            assert!(
                gap >= style::SPACE_SM,
                "{layout:?} at {width}: gap {gap} after the rule"
            );
        }
    }

    #[test]
    fn a_filling_quick_area_below_its_minimum_scrolls_at_the_minimum_width() {
        let [_, narrow] = boxed_strip(QuickLayout::Fill { min_width: 200.0 }, Length::Fill, 240.0);
        assert_eq!(narrow.width, 200.0);

        let [_, wide] = boxed_strip(QuickLayout::Fill { min_width: 200.0 }, Length::Fill, 600.0);
        assert!(wide.width > 200.0, "{wide:?}");
    }

    #[test]
    fn the_rule_between_the_last_tab_and_the_quick_actions_stays() {
        let mut panels = quick_panels();
        let _ = panels.update(Message::TabActivated(PanelId::new("cmd")));

        let laid = laid_out_strip(&panels);

        let [log, cmd, ..] = laid.focusables[..] else {
            panic!("two tabs and the quick actions: {:?}", laid.focusables);
        };
        let [rule] = laid.rules[..] else {
            panic!("one rule: {:?}", laid.rules);
        };
        assert!(log.x + log.width < cmd.x);
        assert!(rule.x >= cmd.x + cmd.width, "after the last tab");
    }

    #[test]
    fn the_strip_shows_the_quick_actions_of_the_active_tab_only() {
        let quick = |panels: &Panels<Message>| {
            let bottom = slots_of(panels).bottom.take().expect("a strip");
            crate::widgets::annotated::probe::collect::<ControlName, Message>(bottom)
                .iter()
                .filter(|name| name.name == "Quick action")
                .count()
        };
        let mut panels = quick_panels();
        assert_eq!(quick(&panels), 0, "the first tab is active and has none");

        let _ = panels.update(Message::TabActivated(PanelId::new("cmd")));
        assert!(quick(&panels) > 0, "right-clicking the tab shows them");
        assert_eq!(panels.dock().drawer(), None, "with the drawer closed");

        let _ = panels.update(Message::TabClicked(PanelId::new("cmd")));
        assert!(quick(&panels) > 0, "and with it open");

        let _ = panels.update(Message::TabActivated(PanelId::new("log")));
        assert_eq!(quick(&panels), 0);
    }

    #[test]
    fn a_press_in_a_quick_field_holds_the_keyboard_without_opening_the_drawer() {
        let mut panels = Panels::<Message>::default();
        panels
            .register(
                Boxed {
                    layout: QuickLayout::Fill { min_width: 200.0 },
                    width: Length::Fill,
                },
                Slot::Bottom,
            )
            .expect("bottom");
        let mut strip = Probe::new(slots_of(&panels).bottom.take().expect("strip"));

        let (moved, at) = pointer(500.0, 13.0);
        let clicked = strip.send_at(&[moved, press(), release()], at);
        let (moved, at) = pointer(893.0, 13.0);
        let left = strip.send_at(&[moved, press(), release()], at);
        drop(strip);

        assert!(
            clicked
                .iter()
                .any(|message| matches!(message, Message::QuickFocused(true))),
            "{clicked:?}"
        );
        assert!(
            !clicked
                .iter()
                .any(|message| matches!(message, Message::PanelPressed(_))),
            "a PanelPressed would open the drawer: {clicked:?}"
        );
        assert!(
            left.iter()
                .any(|message| matches!(message, Message::QuickFocused(false))),
            "{left:?}"
        );

        for message in clicked {
            let _ = panels.update(message);
        }
        assert!(panels.holds_keyboard());
        assert_eq!(panels.dock().drawer(), None);
        assert_eq!(panels.dock().focus(), None);
    }

    #[test]
    fn only_the_blank_strip_end_leaves_and_quick_actions_never_change_the_strip_height() {
        let mut panels = quick_panels();
        let pointed = |panels: &Panels<Message>, x: f32| {
            let mut strip = Probe::new(slots_of(panels).bottom.take().expect("strip"));
            let (moved, at) = pointer(x, 13.0);
            debug(vec![strip.send_at(&[moved], at)])
        };
        assert_eq!(
            pointed(&panels, 880.0),
            ["[OverlayLeft]"],
            "no quick actions"
        );
        let plain = slots_of(&panels).extents.bottom;

        let _ = panels.update(Message::TabActivated(PanelId::new("cmd")));

        // The 40 wide buttons overflow the 900 wide window, so no blank end is left.
        assert_eq!(pointed(&panels, 880.0), ["[]"], "over a quick action");
        assert_eq!(slots_of(&panels).extents.bottom, plain);
        assert_eq!(plain, super::super::dock::STRIP_THICKNESS);
    }

    /// A collapsed `tree` edge tab on the left, and bottom drawer tabs `log` and `cmd` that open
    /// when the pointer reaches them.
    fn hover_drawer_panels() -> Panels<Message> {
        let mut panels = collapsed_panels();
        panels.register(Blank("cmd"), Slot::Bottom).expect("bottom");
        panels.set_open_on(Slot::Bottom, super::super::state::OpenOn::Hover);
        panels
    }

    /// The messages the left strip sends when the pointer reaches its first tab.
    fn left_strip_enter(panels: &Panels<Message>) -> Vec<String> {
        let mut strip = Probe::new(slots_of(panels).left.take().expect("strip"));
        let (moved, at) = pointer(6.0, 13.0);
        debug(vec![strip.send_at(&[moved], at)])
    }

    #[test]
    fn the_pointer_reaching_the_left_strip_leaves_a_hover_opened_drawer() {
        let mut panels = hover_drawer_panels();
        assert_eq!(
            left_strip_enter(&panels),
            ["[]"],
            "no drawer, nothing to leave"
        );

        let _ = panels.update(Message::TabHovered(PanelId::new("log")));
        assert_eq!(
            left_strip_enter(&panels),
            ["[OverlayLeft]"],
            "a collapsed tab has no hover of its own"
        );

        let _ = panels.update(Message::OverlayLeft);
        assert_eq!(panels.dock().drawer(), None, "the drawer closed");
    }

    #[test]
    fn the_pointer_reaching_the_left_strip_keeps_a_focused_drawer_and_the_left_overlay() {
        let mut panels = hover_drawer_panels();
        let _ = panels.update(Message::TabClicked(PanelId::new("log")));
        let _ = panels.update(Message::OverlayLeft);
        assert_eq!(
            panels.dock().drawer(),
            Some(&PanelId::new("log")),
            "focused"
        );

        let panels = open_overlay_panels();
        assert_eq!(
            left_strip_enter(&panels),
            ["[TabHovered(PanelId(\"tree\"))]"],
            "an open left overlay is not left by its own strip"
        );
    }

    #[test]
    fn the_drawer_floats_above_the_strip_and_the_backdrop_covers_the_rest_of_the_workspace() {
        let mut panels = drawer_panels();
        let _ = panels.update(Message::TabClicked(PanelId::new("log")));
        let mut overlay = Probe::new(slots_of(&panels).overlay.take().expect("overlay"));

        // The drawer is 140 high and fills the width of the probe window's bottom edge.
        for (x, y) in [(450.0, 650.0), (450.0, 566.0), (5.0, 699.0)] {
            let (moved, at) = pointer(x, y);
            assert!(
                overlay.send_at(&[moved], at).is_empty(),
                "({x}, {y}) is in the drawer"
            );
        }
        let (moved, at) = pointer(450.0, 540.0);
        assert_eq!(
            debug(vec![overlay.send_at(&[moved], at)]),
            ["[OverlayLeft]"],
            "just above the drawer is the backdrop"
        );
    }

    #[test]
    fn the_drawer_overlay_has_the_height_of_the_drawer_that_is_open() {
        let mut panels = drawer_panels();
        let _ = panels.update(Message::TabClicked(PanelId::new("log")));
        let _ = panels.update(Message::ResizeStarted(Slot::Bottom));
        let _ = panels.update(Message::PointerMoved(iced::Point::new(450.0, 300.0)));
        let _ = panels.update(Message::PointerMoved(iced::Point::new(450.0, 240.0)));
        let _ = panels.update(Message::ResizeEnded);

        // The probe window is 700 high: the 200 high log drawer reaches up to y = 500, the
        // 140 high cmd drawer only to y = 560.
        let backdrop_at = |panels: &Panels<Message>, y| {
            let mut overlay = Probe::new(slots_of(panels).overlay.take().expect("overlay"));
            let (moved, at) = pointer(450.0, y);
            debug(vec![overlay.send_at(&[moved], at)]) == ["[OverlayLeft]"]
        };
        assert!(!backdrop_at(&panels, 520.0), "log is 200 high");
        assert!(backdrop_at(&panels, 490.0));

        let _ = panels.update(Message::TabClicked(PanelId::new("cmd")));
        assert!(backdrop_at(&panels, 520.0), "cmd keeps its own 140");
        assert!(!backdrop_at(&panels, 580.0));

        let _ = panels.update(Message::TabClicked(PanelId::new("log")));
        assert!(!backdrop_at(&panels, 520.0), "log is back at 200");
    }

    #[test]
    fn an_expanded_drawer_fills_the_workspace_and_collapsing_restores_its_own_height() {
        let mut panels = drawer_panels();
        let _ = panels.update(Message::TabClicked(PanelId::new("log")));
        let saved = panels.dock().plan(Slot::Bottom).size;
        // The probe window is 700 high and the drawer rests on its bottom edge.
        let backdrop_at = |panels: &Panels<Message>, y| {
            let mut overlay = Probe::new(slots_of(panels).overlay.take().expect("overlay"));
            let (moved, at) = pointer(450.0, y);
            debug(vec![overlay.send_at(&[moved], at)]) == ["[OverlayLeft]"]
        };
        assert!(backdrop_at(&panels, 700.0 - saved - 20.0), "collapsed");

        let _ = panels.update(Message::ToggleExpanded(PanelId::new("log")));
        assert!(!backdrop_at(&panels, 700.0 - saved - 20.0), "expanded");
        assert!(!backdrop_at(&panels, 20.0), "up to the top of the area");

        let _ = panels.update(Message::ToggleExpanded(PanelId::new("log")));
        assert!(backdrop_at(&panels, 700.0 - saved - 20.0), "restored");
        assert_eq!(panels.dock().plan(Slot::Bottom).size, saved);
    }

    #[test]
    fn the_divider_of_an_expanded_drawer_does_not_start_a_resize() {
        let mut panels = drawer_panels();
        let _ = panels.update(Message::TabClicked(PanelId::new("log")));
        let press_at_top = |panels: &Panels<Message>, y| {
            let mut overlay = Probe::new(slots_of(panels).overlay.take().expect("overlay"));
            let (moved, at) = pointer(450.0, y);
            debug(vec![overlay.send_at(&[moved, press()], at)])
        };
        let top = 700.0 - panels.dock().plan(Slot::Bottom).size + 1.0;
        assert_eq!(
            press_at_top(&panels, top),
            ["[ResizeStarted(Bottom), PanelPressed(PanelId(\"log\"))]"]
        );

        let _ = panels.update(Message::ToggleExpanded(PanelId::new("log")));
        assert_eq!(
            press_at_top(&panels, 1.0),
            ["[PanelPressed(PanelId(\"log\"))]"]
        );
    }

    #[test]
    fn a_press_inside_the_drawer_is_reported_and_one_outside_dismisses_it() {
        let mut panels = drawer_panels();
        let _ = panels.update(Message::TabClicked(PanelId::new("log")));
        let mut overlay = Probe::new(slots_of(&panels).overlay.take().expect("overlay"));

        let (moved, at) = pointer(450.0, 650.0);
        let inside = overlay.send_at(&[moved, press()], at);
        assert_eq!(
            debug(vec![inside]),
            ["[EmptyPressed(PanelId(\"log\")), PanelPressed(PanelId(\"log\"))]"]
        );

        // The divider along the drawer's top edge takes the press for the resize.
        let (moved, at) = pointer(450.0, 561.0);
        let handle = overlay.send_at(&[moved, press()], at);
        assert_eq!(
            debug(vec![handle]),
            ["[ResizeStarted(Bottom), PanelPressed(PanelId(\"log\"))]"]
        );

        let (moved, at) = pointer(450.0, 300.0);
        let outside = overlay.send_at(&[moved, press()], at);
        assert!(
            debug(vec![outside]).concat().contains("DismissOverlay"),
            "a press on the workspace behind it dismisses the drawer"
        );
    }

    #[test]
    fn a_drawer_taller_than_the_workspace_is_laid_out_inside_it() {
        let mut panels = drawer_panels();
        let _ = panels.update(Message::TabClicked(PanelId::new("log")));
        while panels.dock().plan(Slot::Bottom).size < Slot::Bottom.max_size() {
            let _ = panels.update(Message::ResizeDivider(super::super::Heading::Up));
        }
        let mut slots = layout::Slots::default();
        panels.fill_slots(&mut slots, |message| message);
        // The workspace is 300 - toolbar - status - strip high: far below the 480 drawer.
        let mut window = Probe::sized(layout::view(slots), iced::Size::new(900.0, 300.0));

        let (moved, at) = pointer(450.0, layout::TOOLBAR_HEIGHT + 2.0);
        assert_eq!(
            debug(vec![window.send_at(&[moved, press()], at)]),
            ["[ResizeStarted(Bottom), PanelPressed(PanelId(\"log\"))]"],
            "the drawer's top divider sits at the top of the workspace"
        );
        let (moved, at) = pointer(450.0, layout::TOOLBAR_HEIGHT / 2.0);
        assert!(
            window.send_at(&[moved, press()], at).is_empty(),
            "the toolbar is not covered"
        );
    }

    /// A panel whose header carries its own controls.
    struct Acting(&'static str);

    impl PanelHost<Message> for Acting {
        fn id(&self) -> PanelId {
            PanelId::new(self.0)
        }
        fn title(&self) -> &str {
            self.0
        }
        fn icon(&self) -> &str {
            "A"
        }
        fn slots(&self) -> &[Slot] {
            &Slot::ALL
        }
        fn view(&self) -> Element<'_, Message> {
            space::horizontal().into()
        }
        fn header_actions(&self) -> Option<Element<'_, Message>> {
            Some(text("header action").into())
        }
    }

    /// Every text a view shows, in tree order.
    struct Texts(Vec<String>);

    impl iced::advanced::widget::Operation for Texts {
        fn text(&mut self, _: Option<&iced::advanced::widget::Id>, _: iced::Rectangle, text: &str) {
            self.0.push(text.to_owned());
        }

        fn traverse(
            &mut self,
            operate: &mut dyn FnMut(&mut dyn iced::advanced::widget::Operation),
        ) {
            operate(self);
        }
    }

    #[test]
    fn a_host_header_actions_sit_between_the_title_and_close_in_both_slots() {
        let mut panels = Panels::<Message>::default();
        panels.register(Acting("tree"), Slot::Left).expect("left");
        panels
            .register(Acting("log"), Slot::Bottom)
            .expect("bottom");
        let _ = panels.update(Message::TabClicked(PanelId::new("log")));

        let mut slots = slots_of(&panels);
        let left = slots.left.take().expect("the docked panel");
        let drawer = slots.overlay.take().expect("the open drawer");
        for (view, title, close) in [
            (left, "TREE", strings::PANEL_COLLAPSE),
            (drawer, "LOG", strings::DRAWER_CLOSE),
        ] {
            let mut texts = Texts(Vec::new());
            Probe::new(view).operate(&mut texts);
            // The focused panel's title carries the focus marker.
            let at = |wanted: &str| texts.0.iter().position(|text| text.ends_with(wanted));
            let positions = [at(title), at("header action"), at(close)];
            assert!(positions.iter().all(Option::is_some), "{:?}", texts.0);
            assert!(
                positions[0] < positions[1] && positions[1] < positions[2],
                "{:?}",
                texts.0
            );
        }
    }
}
