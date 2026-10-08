//! The monitor choice of the RDP account dialog (7-3) and of the session editor's RDP tab: the
//! desktop in a tab (the default), or full screen on all or some of the local monitors,
//! optionally spanned as one remote monitor. The dialog starts from the session's saved choice
//! and what the user changes there is kept for this run only; monitors are remembered by OS
//! name, so a monitor plugged in later starts selected.

use iced::Element;
use iced::widget::{column, text};
use transitus_core::model::RdpMonitorChoice;
use transitus_display::{Monitor, MonitorLayout};

use crate::widgets::key_check::key_check;
use crate::{monitors, strings};

/// One change of a monitor choice, from the dialog's picker or the editor's control.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Message {
    OnMonitors(bool),
    /// The monitor of that OS name is used (`true`) or left out.
    Select(String, bool),
    Span(bool),
}

impl Message {
    /// Applies the change to `choice`.
    pub fn apply(self, choice: &mut RdpMonitorChoice) {
        match self {
            Self::OnMonitors(on) => choice.on_monitors = on,
            Self::Select(name, true) => {
                choice.left_out.remove(&name);
            }
            Self::Select(name, false) => {
                choice.left_out.insert(name);
            }
            Self::Span(span) => choice.span = span,
        }
    }
}

/// What a multi-monitor connect needs.
#[derive(Clone, Debug, PartialEq)]
pub struct MonitorSetup {
    pub layout: MonitorLayout,
    pub span: bool,
    /// See `monitors::placement_scale`.
    pub placement_scale: f32,
}

/// The monitor choices: the tab or the monitors, a check for each of `monitors` (and, with
/// `show_absent`, for each left-out monitor that is not connected now) and the span check.
/// `send` wraps each change in the caller's message.
pub fn choice_view<'a, M: 'a>(
    monitors: &[Monitor],
    choice: &RdpMonitorChoice,
    show_absent: bool,
    send: impl Fn(Message) -> M + Clone + 'a,
) -> Element<'a, M> {
    let on_tab = send.clone();
    let on_monitors = send.clone();
    let mut content = column![
        key_check(!choice.on_monitors)
            .label(strings::RDP_DISPLAY_IN_TAB)
            .on_toggle(move |tab| on_tab(Message::OnMonitors(!tab))),
        key_check(choice.on_monitors)
            .label(strings::RDP_DISPLAY_ON_MONITORS)
            .on_toggle(move |on| on_monitors(Message::OnMonitors(on))),
    ]
    .spacing(6);
    if choice.on_monitors {
        let mut rows: Vec<(String, String, bool)> = monitors
            .iter()
            .enumerate()
            .map(|(index, monitor)| {
                (
                    strings::rdp_monitor_label(index + 1, monitor),
                    monitor.name.clone(),
                    !choice.left_out.contains(&monitor.name),
                )
            })
            .collect();
        if show_absent {
            rows.extend(
                choice
                    .left_out
                    .iter()
                    .filter(|name| !monitors.iter().any(|m| &m.name == *name))
                    .map(|name| (strings::rdp_monitor_absent(name), name.clone(), false)),
            );
        }
        let mut list = column(rows.into_iter().map(|(label, name, selected)| {
            let send = send.clone();
            key_check(selected)
                .label(label)
                .size(14)
                .on_toggle(move |on| send(Message::Select(name.clone(), on)))
                .into()
        }))
        .spacing(4)
        .padding([0, 24]);
        list = list.push(
            key_check(choice.span)
                .label(strings::RDP_SPAN_MONITORS)
                .size(14)
                .on_toggle(move |on| send(Message::Span(on))),
        );
        content = content.push(list);
    }
    content.into()
}

/// The picker state inside the dialog.
#[derive(Clone, Debug)]
pub struct MonitorPicker {
    monitors: Vec<Monitor>,
    choice: RdpMonitorChoice,
}

impl MonitorPicker {
    /// The local `monitors` with `choice` applied. Without monitors the picker is hidden and
    /// the desktop goes to a tab.
    pub fn new(monitors: Vec<Monitor>, choice: &RdpMonitorChoice) -> Self {
        let mut choice = choice.clone();
        choice.on_monitors &= !monitors.is_empty();
        Self { monitors, choice }
    }

    pub fn update(&mut self, message: Message) {
        let message = match message {
            Message::OnMonitors(on) => Message::OnMonitors(on && !self.monitors.is_empty()),
            other => other,
        };
        message.apply(&mut self.choice);
    }

    fn chosen(&self) -> impl Iterator<Item = &Monitor> {
        self.monitors
            .iter()
            .filter(|m| !self.choice.left_out.contains(&m.name))
    }

    /// Whether the dialog may connect: a tab, or at least one monitor.
    pub fn is_ready(&self) -> bool {
        !self.choice.on_monitors || self.chosen().next().is_some()
    }

    /// The choice to remember for this run.
    pub fn choice(&self) -> RdpMonitorChoice {
        self.choice.clone()
    }

    /// The monitors to connect on; `None` for a tab.
    pub fn setup(&self) -> Option<MonitorSetup> {
        if !self.choice.on_monitors {
            return None;
        }
        Some(MonitorSetup {
            layout: MonitorLayout::new(self.chosen().cloned())?,
            span: self.choice.span,
            placement_scale: monitors::placement_scale(&self.monitors),
        })
    }

    /// The picker; `None` when no monitors are known.
    pub fn view(&self) -> Option<Element<'_, Message>> {
        if self.monitors.is_empty() {
            return None;
        }
        let mut content = column![choice_view(&self.monitors, &self.choice, false, |m| m)];
        if !self.is_ready() {
            content = content.push(
                text(strings::RDP_SELECT_A_MONITOR)
                    .size(12)
                    .style(text::danger),
            );
        }
        Some(content.spacing(6).into())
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

    fn names(picker: &MonitorPicker) -> Vec<String> {
        picker
            .setup()
            .expect("monitors")
            .layout
            .monitors()
            .iter()
            .map(|m| m.name.clone())
            .collect()
    }

    #[test]
    fn the_default_is_a_tab() {
        let picker = MonitorPicker::new(three(), &RdpMonitorChoice::default());
        assert!(picker.is_ready());
        assert_eq!(picker.setup(), None);
    }

    #[test]
    fn a_subset_is_connected_and_remembered_by_name() {
        let mut picker = MonitorPicker::new(three(), &RdpMonitorChoice::default());
        picker.update(Message::OnMonitors(true));
        picker.update(Message::Select("A".into(), false));
        let setup = picker.setup().expect("monitors");
        assert_eq!(
            names(&picker),
            ["C", "B"],
            "the leftmost is primary without the OS primary"
        );
        assert!(!setup.span);

        // Next time the monitors come in another order and one is new: A stays left out.
        let choice = picker.choice();
        let mut again = vec![monitor("D", 3840, false)];
        again.extend(three());
        let picker = MonitorPicker::new(again, &choice);
        assert_eq!(names(&picker), ["C", "B", "D"]);
    }

    #[test]
    fn the_saved_choice_is_where_the_picker_starts() {
        let saved = RdpMonitorChoice {
            on_monitors: true,
            left_out: ["B".to_owned(), "gone".to_owned()].into(),
            span: true,
        };
        let picker = MonitorPicker::new(three(), &saved);
        assert!(picker.is_ready());
        assert_eq!(names(&picker), ["A", "C"]);
        assert!(picker.setup().expect("monitors").span);
        assert_eq!(
            picker.choice(),
            saved,
            "a monitor that is not connected stays left out"
        );
    }

    #[test]
    fn nothing_selected_cannot_connect_and_span_is_passed_on() {
        let mut picker = MonitorPicker::new(three(), &RdpMonitorChoice::default());
        picker.update(Message::OnMonitors(true));
        picker.update(Message::Span(true));
        assert!(picker.setup().expect("monitors").span);
        for name in ["A", "B", "C"] {
            picker.update(Message::Select(name.into(), false));
        }
        assert!(!picker.is_ready());
        assert_eq!(picker.setup(), None);
    }

    #[test]
    fn without_monitors_there_is_nothing_to_pick() {
        let choice = RdpMonitorChoice {
            on_monitors: true,
            ..RdpMonitorChoice::default()
        };
        let mut picker = MonitorPicker::new(Vec::new(), &choice);
        picker.update(Message::OnMonitors(true));
        assert!(picker.view().is_none());
        assert!(picker.is_ready());
        assert_eq!(picker.setup(), None);
    }

    #[test]
    fn a_change_applies_to_a_saved_choice() {
        let mut choice = RdpMonitorChoice::default();
        Message::OnMonitors(true).apply(&mut choice);
        Message::Select("B".into(), false).apply(&mut choice);
        Message::Span(true).apply(&mut choice);
        assert_eq!(
            choice,
            RdpMonitorChoice {
                on_monitors: true,
                left_out: ["B".to_owned()].into(),
                span: true,
            }
        );
        Message::Select("B".into(), true).apply(&mut choice);
        assert!(choice.left_out.is_empty());
    }
}
