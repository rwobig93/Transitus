//! Turns the dock model into widgets. Thin on purpose: every decision (what is docked, which
//! tabs exist, whether an overlay is open, how big anything is) comes from a [`SlotPlan`] made
//! by [`super::dock::Dock`], where it is tested.

use iced::widget::{button, column, container, mouse_area, row, space, stack, text, tooltip};
use iced::{Alignment, Element, Length, alignment, mouse};

use super::dock::{STRIP_THICKNESS, SlotPlan, Tab, TabKind};
use super::{Message, PanelHost, PanelId, Panels, Slot};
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
            .map(|(tab, host)| tab_button(plan.slot, tab, host, wrap));
        match plan.slot {
            Slot::Left | Slot::Right => container(column(tabs).spacing(PADDING))
                .width(STRIP_THICKNESS)
                .height(Length::Fill)
                .padding(2.0)
                .style(container::bordered_box)
                .into(),
            Slot::Bottom => container(row(tabs).spacing(PADDING))
                .width(Length::Fill)
                .height(STRIP_THICKNESS)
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
        let title = text(host.title())
            .size(HEADER_TEXT_SIZE)
            .width(Length::Fill)
            .style(if focused {
                text::primary
            } else {
                text::default
            });
        let (pin_label, close_label) = if docked {
            (strings::PANEL_UNPIN, strings::PANEL_COLLAPSE)
        } else {
            (strings::PANEL_PIN, strings::PANEL_HIDE)
        };
        let header = row![
            title,
            header_button(pin_label, wrap(Message::TogglePinned(id.clone()))),
            header_button(close_label, wrap(Message::ToggleCollapsed(id))),
        ]
        .spacing(PADDING)
        .padding(PADDING)
        .align_y(Alignment::Center);

        column![
            header,
            container(host.view())
                .padding(PADDING)
                .width(Length::Fill)
                .height(Length::Fill),
        ]
        .width(Length::Fill)
        .height(Length::Fill)
        .into()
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
    button(text(label).size(TAB_TEXT_SIZE))
        .padding([1.0, PADDING])
        .style(button::text)
        .on_press(message)
        .into()
}

fn tab_button<'a, M: Clone + Send + 'static>(
    slot: Slot,
    tab: &Tab,
    host: &'a dyn PanelHost<M>,
    wrap: fn(Message) -> M,
) -> Element<'a, M> {
    let style = if tab.open || tab.kind == TabKind::Collapsed {
        button::primary
    } else {
        button::secondary
    };
    let label = match slot {
        Slot::Left | Slot::Right => host.icon().to_owned(),
        Slot::Bottom => format!("{} {}", host.icon(), host.title()),
    };
    let tab_button = button(text(label).size(TAB_TEXT_SIZE).center())
        .padding([1.0, PADDING])
        .style(style)
        .on_press(wrap(Message::TabClicked(tab.id.clone())));
    let position = match slot {
        Slot::Left => tooltip::Position::Right,
        Slot::Right => tooltip::Position::Left,
        Slot::Bottom => tooltip::Position::Top,
    };
    tooltip(
        tab_button,
        container(text(host.title()).size(TAB_TEXT_SIZE))
            .padding(PADDING)
            .style(container::bordered_box),
        position,
    )
    .into()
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
