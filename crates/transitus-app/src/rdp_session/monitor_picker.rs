//! The monitor choice of the RDP account dialog (7-3): the desktop in a tab (the default), or
//! full screen on all or some of the local monitors, optionally spanned as one remote monitor.
//! The choice is remembered per session for this run, like the user name; monitors are
//! remembered by OS name, so a monitor plugged in later starts selected.

use std::collections::BTreeSet;

use iced::Element;
use iced::widget::{column, text};
use transitus_display::{Monitor, MonitorLayout};

use crate::widgets::key_check::key_check;
use crate::{monitors, strings};

/// What the user chose last time (per session, this run).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MonitorChoice {
    on_monitors: bool,
    /// Monitors left out, by OS name.
    left_out: BTreeSet<String>,
    span: bool,
}

/// The picker's messages.
#[derive(Clone, Debug)]
pub enum Message {
    OnMonitors(bool),
    Select(usize, bool),
    Span(bool),
}

/// What a multi-monitor connect needs.
#[derive(Clone, Debug, PartialEq)]
pub struct MonitorSetup {
    pub layout: MonitorLayout,
    pub span: bool,
    /// See `monitors::placement_scale`.
    pub placement_scale: f32,
}

/// The picker state inside the dialog.
#[derive(Clone, Debug)]
pub struct MonitorPicker {
    monitors: Vec<Monitor>,
    selected: Vec<bool>,
    on_monitors: bool,
    span: bool,
}

impl MonitorPicker {
    /// The local `monitors` with `choice` applied. Without monitors the picker is hidden and
    /// the desktop goes to a tab.
    pub fn new(monitors: Vec<Monitor>, choice: &MonitorChoice) -> Self {
        let selected = monitors
            .iter()
            .map(|m| !choice.left_out.contains(&m.name))
            .collect();
        Self {
            on_monitors: choice.on_monitors && !monitors.is_empty(),
            span: choice.span,
            monitors,
            selected,
        }
    }

    pub fn update(&mut self, message: Message) {
        match message {
            Message::OnMonitors(on) => self.on_monitors = on && !self.monitors.is_empty(),
            Message::Select(index, on) => {
                if let Some(selected) = self.selected.get_mut(index) {
                    *selected = on;
                }
            }
            Message::Span(span) => self.span = span,
        }
    }

    /// Whether the dialog may connect: a tab, or at least one monitor.
    pub fn is_ready(&self) -> bool {
        !self.on_monitors || self.selected.contains(&true)
    }

    /// The choice to remember.
    pub fn choice(&self) -> MonitorChoice {
        MonitorChoice {
            on_monitors: self.on_monitors,
            left_out: self
                .monitors
                .iter()
                .zip(&self.selected)
                .filter(|(_, selected)| !**selected)
                .map(|(m, _)| m.name.clone())
                .collect(),
            span: self.span,
        }
    }

    /// The monitors to connect on; `None` for a tab.
    pub fn setup(&self) -> Option<MonitorSetup> {
        if !self.on_monitors {
            return None;
        }
        let chosen = self
            .monitors
            .iter()
            .zip(&self.selected)
            .filter(|(_, selected)| **selected)
            .map(|(m, _)| m.clone());
        Some(MonitorSetup {
            layout: MonitorLayout::new(chosen)?,
            span: self.span,
            placement_scale: monitors::placement_scale(&self.monitors),
        })
    }

    /// The picker; `None` when no monitors are known.
    pub fn view(&self) -> Option<Element<'_, Message>> {
        if self.monitors.is_empty() {
            return None;
        }
        let mut content = column![
            key_check(!self.on_monitors)
                .label(strings::RDP_DISPLAY_IN_TAB)
                .on_toggle(|tab| Message::OnMonitors(!tab)),
            key_check(self.on_monitors)
                .label(strings::RDP_DISPLAY_ON_MONITORS)
                .on_toggle(Message::OnMonitors),
        ]
        .spacing(6);
        if self.on_monitors {
            let mut list = column![].spacing(4).padding([0, 24]);
            for (index, (monitor, selected)) in self.monitors.iter().zip(&self.selected).enumerate()
            {
                list = list.push(
                    key_check(*selected)
                        .label(strings::rdp_monitor_label(index + 1, monitor))
                        .size(14)
                        .on_toggle(move |on| Message::Select(index, on)),
                );
            }
            list = list.push(
                key_check(self.span)
                    .label(strings::RDP_SPAN_MONITORS)
                    .size(14)
                    .on_toggle(Message::Span),
            );
            if !self.is_ready() {
                list = list.push(
                    text(strings::RDP_SELECT_A_MONITOR)
                        .size(12)
                        .style(text::danger),
                );
            }
            content = content.push(list);
        }
        Some(content.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn monitor(name: &str, x: i32, primary: bool) -> Monitor {
        Monitor {
            name: name.into(),
            x,
            y: 0,
            width: 1920,
            height: 1080,
            scale: 1.0,
            primary,
        }
    }

    fn three() -> Vec<Monitor> {
        vec![
            monitor("A", 0, true),
            monitor("B", 1920, false),
            monitor("C", -1920, false),
        ]
    }

    #[test]
    fn the_default_is_a_tab() {
        let picker = MonitorPicker::new(three(), &MonitorChoice::default());
        assert!(picker.is_ready());
        assert_eq!(picker.setup(), None);
    }

    #[test]
    fn a_subset_is_connected_and_remembered_by_name() {
        let mut picker = MonitorPicker::new(three(), &MonitorChoice::default());
        picker.update(Message::OnMonitors(true));
        picker.update(Message::Select(0, false));
        let setup = picker.setup().expect("monitors");
        let names: Vec<_> = setup
            .layout
            .monitors()
            .iter()
            .map(|m| m.name.as_str())
            .collect();
        assert_eq!(
            names,
            ["C", "B"],
            "the leftmost is primary without the OS primary"
        );
        assert!(!setup.span);

        // Next time the monitors come in another order and one is new: A stays left out.
        let choice = picker.choice();
        let mut again = vec![monitor("D", 3840, false)];
        again.extend(three());
        let picker = MonitorPicker::new(again, &choice);
        let names: Vec<_> = picker
            .setup()
            .expect("monitors")
            .layout
            .monitors()
            .iter()
            .map(|m| m.name.clone())
            .collect();
        assert_eq!(names, ["C", "B", "D"]);
    }

    #[test]
    fn nothing_selected_cannot_connect_and_span_is_passed_on() {
        let mut picker = MonitorPicker::new(three(), &MonitorChoice::default());
        picker.update(Message::OnMonitors(true));
        picker.update(Message::Span(true));
        assert!(picker.setup().expect("monitors").span);
        for index in 0..3 {
            picker.update(Message::Select(index, false));
        }
        assert!(!picker.is_ready());
        assert_eq!(picker.setup(), None);
    }

    #[test]
    fn without_monitors_there_is_nothing_to_pick() {
        let choice = MonitorChoice {
            on_monitors: true,
            ..MonitorChoice::default()
        };
        let mut picker = MonitorPicker::new(Vec::new(), &choice);
        picker.update(Message::OnMonitors(true));
        assert!(picker.view().is_none());
        assert!(picker.is_ready());
        assert_eq!(picker.setup(), None);
    }
}
