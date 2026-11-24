//! Per-monitor remote display windows (RDP, VNC): one borderless full-screen window
//! per monitor of a `transitus_display::MonitorLayout` (or per remote screen,
//! [`MonitorWindows::open_screens`]), each with its own [`RemoteDisplay`] over that monitor's
//! framebuffer, grouped under the tab that owns the session. `WindowModes` owns the
//! [`MonitorWindows`] and its windows; this is the one way the app opens windows for a remote
//! desktop.
//!
//! # Using it (through `WindowModes`)
//!
//! 1. Decode into `DesktopSurfaces::per_monitor(&layout)` and open the group with
//!    `WindowModes::open_monitor_windows(owner, &layout, framebuffers, placement_scale)`
//!    (`monitors::placement_scale`); keep the returned [`MonitorGroup`].
//! 2. Input from the displays arrives like a tab's, as `workspace::Event::RemoteDisplay
//!    { tab: owner, .. }` tagged with the monitor window; pointer positions already include
//!    the monitor's desktop origin. The displays never ask for a resize (they have their
//!    monitor's size and draw 1:1, `ScaleMode::Actual`), and Ctrl+Alt+Enter ("leave full
//!    screen") closes the group.
//! 3. Pointer shapes and the negotiated scale go to every display of the group
//!    (`WindowModes::monitor_displays_mut`).
//! 4. A group lives and dies together: when one of its windows closes (the user, the OS, or
//!    `WindowModes::close_monitor_windows`), the others are closed too, and once the last is
//!    gone `WindowModes::take_closed_monitor_groups` reports the group (once). End or detach
//!    the session then; a newer group of the same tab is unaffected.
//!
//! 5. While a modal dialog is open in the main window (`WindowModes::set_modal`) the displays
//!    send nothing and show a banner; opening one releases what they hold (as events for the
//!    owner), and the keyboard is not re-claimed on close: the user clicks the display. The
//!    same holds for the windows of a tab a script's run holds (`WindowModes::set_tab_holds`),
//!    until the run lets it go.
//! 6. Every window has the full-screen action bar (`ActionBar::fullscreen`, open for a moment
//!    after it opens, then folded to its handle on the left edge). Exit full screen closes the
//!    group like Ctrl+Alt+Enter; a chord goes to the owner as its key presses and releases, in
//!    the same `workspace::Event::RemoteDisplay` input event as the display's (nothing while a
//!    modal dialog is open). With the "Remote action bar" setting off, or while the owner tab
//!    takes no chords (view-only, not connected: `Chrome::sends_keys`), the bar holds Exit full
//!    screen alone.
//!
//! Remote screens that are not one-to-one with local monitors (VNC splits) open through
//! [`MonitorWindows::open_screens`]: each [`ScreenWindow`] names its monitor, or none when the
//! local layout has fewer monitors than the desktop has screens ([`assign_monitors`]); that
//! window is an ordinary decorated one. The exit rules are the same.
//!
//! Placement is best effort: a window opens at its monitor's centre, converted to logical
//! pixels with the scale the OS places new windows with, then goes full screen on the monitor
//! it landed on. Wayland ignores positions (see `windows`), so there every window may land on
//! the same output (a manual check in the human-review list).

use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

use iced::widget::{Stack, container, space, text};
use iced::{Element, Length, Size, Task, window};
use transitus_core::model::RdpBarPosition;
use transitus_display::{Monitor, MonitorLayout, ScaleMode, SharedFramebuffer};

use crate::monitors;
use crate::strings;
use crate::style;
use crate::widgets::action_bar::{self, ActionBar, ExitFullscreen};
use crate::widgets::remote_display::{self, RemoteDisplay};
use crate::windows::{WindowRegistry, WindowRequest, WindowRole};
use crate::workspace::TabId;

/// Smallest window of a screen without a monitor.
const MIN_WINDOW: Size = Size::new(320.0, 200.0);

/// One opened set of monitor windows. Numbers are never reused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MonitorGroup(u64);

/// A message of the display or the action bar of monitor window `window`.
#[derive(Clone, Debug)]
pub struct Message {
    window: window::Id,
    kind: Kind,
}

#[derive(Clone, Debug)]
enum Kind {
    Display(remote_display::Message),
    Bar(action_bar::Message<ExitFullscreen>),
}

impl Message {
    pub fn window(&self) -> window::Id {
        self.window
    }

    /// A message of `display` as window `window` hosts it (tests of the hosts' routing).
    #[cfg(test)]
    pub fn for_test(window: window::Id, display: remote_display::Message) -> Self {
        Self {
            window,
            kind: Kind::Display(display),
        }
    }

    /// A message of the action bar of window `window` (tests of the hosts' routing).
    #[cfg(test)]
    pub fn bar_for_test(window: window::Id, bar: action_bar::Message<ExitFullscreen>) -> Self {
        Self {
            window,
            kind: Kind::Bar(bar),
        }
    }
}

/// One window of a group opened by [`MonitorWindows::open_screens`].
#[derive(Debug)]
pub struct ScreenWindow {
    /// The local monitor it goes full screen on; `None` opens a decorated window.
    pub monitor: Option<Monitor>,
    /// Where the framebuffer's top-left is in the remote desktop (added to pointer positions).
    pub origin: (u32, u32),
    pub scale: ScaleMode,
    pub framebuffer: SharedFramebuffer,
}

/// The monitor of `layout` for each of `count` screens, in order; screens beyond the layout's
/// monitors, or all of them without a layout, get none.
pub fn assign_monitors(layout: Option<&MonitorLayout>, count: usize) -> Vec<Option<&Monitor>> {
    let monitors = layout.map_or(&[][..], MonitorLayout::monitors);
    (0..count).map(|index| monitors.get(index)).collect()
}

struct MonitorWindow {
    owner: TabId,
    group: MonitorGroup,
    /// Position in the layout (0 = the remote primary).
    index: usize,
    display: RemoteDisplay,
    bar: ActionBar<ExitFullscreen>,
    /// Whether the bar shows its chords: the flag of the owning tab, on until it is told.
    action_bar: bool,
}

/// Every monitor window. See the module docs.
#[derive(Default)]
pub struct MonitorWindows {
    windows: BTreeMap<window::Id, MonitorWindow>,
    next_group: u64,
    closed: Vec<MonitorGroup>,
    /// Owners of the windows that took the keyboard since the last
    /// [`take_keyboard_gained`](Self::take_keyboard_gained).
    keyboard_gained: Vec<TabId>,
    /// A modal dialog is open in the main window ([`MonitorWindows::set_modal`]).
    modal: bool,
    /// Owners a script's run holds ([`MonitorWindows::set_held`]).
    held: BTreeSet<TabId>,
}

impl std::fmt::Debug for MonitorWindows {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MonitorWindows")
            .field("windows", &self.windows.len())
            .finish_non_exhaustive()
    }
}

impl MonitorWindows {
    /// Opens one window per monitor of `layout` showing the framebuffer at the same position
    /// of `framebuffers` (see the module docs).
    pub fn open(
        &mut self,
        registry: &mut WindowRegistry,
        owner: TabId,
        layout: &MonitorLayout,
        framebuffers: impl IntoIterator<Item = SharedFramebuffer>,
        placement_scale: f32,
    ) -> (MonitorGroup, Task<Message>) {
        let screens = layout
            .monitors()
            .iter()
            .zip(framebuffers)
            .enumerate()
            .filter_map(|(index, (monitor, framebuffer))| {
                let rect = layout.desktop_rect(index)?;
                Some(ScreenWindow {
                    monitor: Some(monitor.clone()),
                    origin: (rect.x, rect.y),
                    scale: ScaleMode::Actual,
                    framebuffer,
                })
            })
            .collect();
        self.open_screens(registry, owner, screens, placement_scale)
    }

    /// Opens one window per entry of `screens` (see the module docs).
    pub fn open_screens(
        &mut self,
        registry: &mut WindowRegistry,
        owner: TabId,
        screens: Vec<ScreenWindow>,
        placement_scale: f32,
    ) -> (MonitorGroup, Task<Message>) {
        self.next_group += 1;
        let group = MonitorGroup(self.next_group);
        let mut tasks = Vec::new();
        for (index, screen) in screens.into_iter().enumerate() {
            let request = match &screen.monitor {
                Some(monitor) => WindowRequest::borderless_fullscreen_at(monitors::window_point(
                    monitor,
                    placement_scale,
                )),
                None => {
                    let framebuffer = screen.framebuffer.lock();
                    let (width, height) = (framebuffer.width() as f32, framebuffer.height() as f32);
                    drop(framebuffer);
                    WindowRequest::sized(
                        Size::new(width / placement_scale, height / placement_scale),
                        MIN_WINDOW,
                    )
                }
            };
            let mut display = RemoteDisplay::new(screen.framebuffer);
            display.set_scale_mode(screen.scale);
            // No workspace or panels in these windows to act on the app's chords: they all
            // go to the remote desktop (Ctrl+Alt+Enter still leaves full screen).
            display.pass_app_chords();
            display.set_suspended(self.modal || self.held.contains(&owner));
            display
                .input_mut()
                .set_desktop_origin(screen.origin.0, screen.origin.1);
            let (id, task) = registry.open(WindowRole::RemoteMonitor, &request);
            let (bar, timer) = ActionBar::fullscreen(Instant::now());
            self.windows.insert(
                id,
                MonitorWindow {
                    owner,
                    group,
                    index,
                    display,
                    bar,
                    action_bar: true,
                },
            );
            tasks.push(task.discard());
            tasks.push(Self::bar_task(id, timer));
        }
        tracing::debug!(?group, windows = tasks.len() / 2, "monitor windows opened");
        (group, Task::batch(tasks))
    }

    /// The bar task of window `id`, as its messages.
    fn bar_task(id: window::Id, task: Task<action_bar::Message<ExitFullscreen>>) -> Task<Message> {
        task.map(move |bar| Message {
            window: id,
            kind: Kind::Bar(bar),
        })
    }

    /// Closes every window of `group`; reported by [`take_closed`](Self::take_closed) once
    /// they are gone.
    pub fn close_group<M: Send + 'static>(
        &mut self,
        registry: &mut WindowRegistry,
        group: MonitorGroup,
    ) -> Task<M> {
        let ids: Vec<_> = self.ids_of(group).collect();
        Task::batch(ids.into_iter().map(|id| registry.close(id)))
    }

    /// Window `id` closed: drops its display and closes the rest of its group.
    pub fn closed<M: Send + 'static>(
        &mut self,
        registry: &mut WindowRegistry,
        id: window::Id,
    ) -> Task<M> {
        let Some(window) = self.windows.remove(&id) else {
            return Task::none();
        };
        if self.ids_of(window.group).next().is_none() {
            tracing::debug!(group = ?window.group, "monitor windows closed");
            self.closed.push(window.group);
            return Task::none();
        }
        self.close_group(registry, window.group)
    }

    /// Hands a message to its display or action bar. Input and chords go back to the owner's
    /// session; resize requests are dropped and "leave full screen" (Ctrl+Alt+Enter or Exit full
    /// screen) closes the group.
    pub fn update(
        &mut self,
        registry: &mut WindowRegistry,
        message: Message,
    ) -> (Option<(TabId, remote_display::Event)>, Task<Message>) {
        let id = message.window;
        let Some(window) = self.windows.get_mut(&id) else {
            return (None, Task::none());
        };
        let (owner, group) = (window.owner, window.group);
        let exit = match message.kind {
            Kind::Display(display) => {
                let had_keyboard = window.display.has_keyboard();
                let event = window.display.update(display);
                if !had_keyboard && window.display.has_keyboard() {
                    self.keyboard_gained.push(owner);
                }
                match event {
                    Some(event @ remote_display::Event::Input(_)) => {
                        return (Some((owner, event)), Task::none());
                    }
                    Some(remote_display::Event::ToggleFullscreen) => true,
                    Some(remote_display::Event::Resize(_)) | None => false,
                }
            }
            Kind::Bar(bar) => match window.bar.update(bar, Instant::now()) {
                (Some(action_bar::Action::Lead(ExitFullscreen)), _) => true,
                (Some(action_bar::Action::Send(combo)), _) => {
                    let event = (!self.modal && !self.held.contains(&owner))
                        .then(|| (owner, remote_display::Event::Input(combo.events())));
                    return (event, Task::none());
                }
                (None, timer) => return (None, Self::bar_task(id, timer)),
            },
        };
        let task = if exit {
            self.close_group(registry, group)
        } else {
            Task::none()
        };
        (None, task)
    }

    /// A modal dialog opened (`true`) or the last one closed. Dialogs are drawn in the main
    /// window only, so meanwhile the displays here send nothing to the remote side and show a
    /// banner saying why. Opening returns the release of what each display held, to send to
    /// its owner; closing does not give the keyboard back (the user clicks the display).
    pub fn set_modal(&mut self, modal: bool) -> Vec<(window::Id, TabId, remote_display::Event)> {
        self.modal = modal;
        self.suspend()
    }

    /// The tabs a script's run holds now: the windows of those owners send nothing to the
    /// remote side and say why in a banner, as under a modal dialog, until the run lets go.
    /// Returns the release of what each newly suspended display held, to send to its owner;
    /// nothing when the set did not change.
    pub fn set_held(
        &mut self,
        held: BTreeSet<TabId>,
    ) -> Vec<(window::Id, TabId, remote_display::Event)> {
        if self.held == held {
            return Vec::new();
        }
        self.held = held;
        self.suspend()
    }

    /// Suspends each display under a modal dialog or a hold of its owner, resumes the rest.
    fn suspend(&mut self) -> Vec<(window::Id, TabId, remote_display::Event)> {
        self.windows
            .iter_mut()
            .filter_map(|(id, window)| {
                let suspended = self.modal || self.held.contains(&window.owner);
                let event = window.display.set_suspended(suspended)?;
                Some((*id, window.owner, event))
            })
            .collect()
    }

    /// Window `window` gained (`true`) or lost focus: its display follows, drawn or not.
    /// Losing it returns the release of what the display held, to send to its owner; regaining
    /// it with the display still focused counts as taking the keyboard
    /// ([`take_keyboard_gained`](Self::take_keyboard_gained)).
    pub fn set_window_active(
        &mut self,
        window: window::Id,
        active: bool,
    ) -> Option<(TabId, remote_display::Event)> {
        let window = self.windows.get_mut(&window)?;
        let had_keyboard = window.display.has_keyboard();
        let event = window.display.set_window_active(active);
        if !had_keyboard && window.display.has_keyboard() {
            self.keyboard_gained.push(window.owner);
        }
        event.map(|event| (window.owner, event))
    }

    /// Owners of the windows that took the keyboard (a click, or the window coming back to the
    /// front) since the last call.
    pub fn take_keyboard_gained(&mut self) -> Vec<TabId> {
        std::mem::take(&mut self.keyboard_gained)
    }

    /// Groups whose windows are all gone since the last call.
    pub fn take_closed(&mut self) -> Vec<MonitorGroup> {
        std::mem::take(&mut self.closed)
    }

    /// Gives every window of `group` the action bar flag of the tab that owns it.
    pub fn set_action_bar(&mut self, group: MonitorGroup, action_bar: bool) {
        for window in self.windows.values_mut().filter(|w| w.group == group) {
            window.action_bar = action_bar;
        }
    }

    /// Moves the action bar of every window of `group` to the edge its owning tab chose.
    pub fn set_bar_position(&mut self, group: MonitorGroup, position: RdpBarPosition) {
        for window in self.windows.values_mut().filter(|w| w.group == group) {
            window.bar.set_position(position);
        }
    }

    /// Every display of `group`, in layout order.
    pub fn displays_mut(&mut self, group: MonitorGroup) -> Vec<&mut RemoteDisplay> {
        let mut displays: Vec<_> = self
            .windows
            .values_mut()
            .filter(|window| window.group == group)
            .collect();
        displays.sort_by_key(|window| window.index);
        displays
            .into_iter()
            .map(|window| &mut window.display)
            .collect()
    }

    /// The owner and layout position of window `id`.
    pub fn describe(&self, id: window::Id) -> Option<(TabId, usize)> {
        self.windows
            .get(&id)
            .map(|window| (window.owner, window.index))
    }

    /// The content of window `id`; `sends_keys` is whether its owner takes key chords now (the
    /// bar holds Exit full screen alone when not).
    pub fn view(&self, id: window::Id, sends_keys: bool) -> Option<Element<'_, Message>> {
        let window = self.windows.get(&id)?;
        // Always two layers, so the display widget keeps its state as the banner toggles.
        let why = if self.modal {
            Some(strings::MONITOR_WINDOW_MODAL_BANNER)
        } else if self.held.contains(&window.owner) {
            Some(strings::SCRIPT_HOLD_BANNER)
        } else {
            None
        };
        let banner: Element<'_, remote_display::Message> = if let Some(why) = why {
            container(
                container(text(why).size(14))
                    .padding([4, 12])
                    .style(style::card),
            )
            .width(Length::Fill)
            .align_x(iced::alignment::Horizontal::Center)
            .padding(8)
            .into()
        } else {
            space::horizontal().into()
        };
        let layers = Stack::new()
            .push(window.display.view())
            .push(banner)
            .width(Length::Fill)
            .height(Length::Fill);
        let content = Element::from(layers).map(Kind::Display);
        let chords = window.action_bar && sends_keys;
        let view = window.bar.over(content, chords, Kind::Bar);
        Some(view.map(move |kind| Message { window: id, kind }))
    }

    fn ids_of(&self, group: MonitorGroup) -> impl Iterator<Item = window::Id> + '_ {
        self.windows
            .iter()
            .filter(move |(_, window)| window.group == group)
            .map(|(id, _)| *id)
    }
}

#[cfg(test)]
mod tests {
    use transitus_display::{DesktopSurfaces, LocalInput, Monitor, RemoteInputEvent};

    use super::*;
    use crate::widgets::action_bar::KeyCombo;
    use crate::widgets::annotated::probe::collect;
    use crate::widgets::named_button::ControlName;
    use crate::windows::Lifecycle;

    fn monitor(x: i32, y: i32, width: u32, height: u32, primary: bool) -> Monitor {
        Monitor {
            name: String::new(),
            x,
            y,
            width,
            height,
            scale: 1.0,
            primary,
        }
    }

    fn layout() -> MonitorLayout {
        MonitorLayout::new([
            monitor(0, 0, 1920, 1080, true),
            monitor(-1280, 300, 1280, 1024, false),
        ])
        .expect("layout")
    }

    fn open(
        registry: &mut WindowRegistry,
        monitors: &mut MonitorWindows,
        owner: TabId,
    ) -> (MonitorGroup, Vec<window::Id>) {
        let layout = layout();
        let surfaces = DesktopSurfaces::per_monitor(&layout).expect("surfaces");
        let before: Vec<_> = registry.ids().collect();
        let (group, _task) = monitors.open(
            registry,
            owner,
            &layout,
            surfaces.framebuffers().cloned(),
            1.0,
        );
        let ids: Vec<_> = registry.ids().filter(|id| !before.contains(id)).collect();
        (group, ids)
    }

    #[test]
    fn a_group_opens_one_monitor_window_per_monitor_at_its_desktop_origin() {
        let mut registry = WindowRegistry::default();
        let mut monitors = MonitorWindows::default();
        let tab = TabId::test(1);
        let (group, ids) = open(&mut registry, &mut monitors, tab);

        assert_eq!(ids.len(), 2);
        assert!(
            ids.iter()
                .all(|id| registry.role(*id) == Some(WindowRole::RemoteMonitor))
        );
        let displays = monitors.displays_mut(group);
        // The primary sits right of the other monitor in the desktop, 0 px down; the other
        // monitor starts at the desktop's left edge, 300 px down.
        let origins: Vec<_> = displays
            .into_iter()
            .map(|display| {
                let input = display.input_mut();
                input.map(LocalInput::FocusGained(
                    transitus_display::Modifiers::default(),
                ));
                input.map(LocalInput::PointerMoved { x: 1, y: 2 })
            })
            .collect();
        assert_eq!(
            origins,
            [
                vec![RemoteInputEvent::PointerMove { x: 1281, y: 2 }],
                vec![RemoteInputEvent::PointerMove { x: 1, y: 302 }],
            ]
        );
        assert_eq!(monitors.describe(ids[0]).map(|d| d.0), Some(tab));
    }

    /// A monitor window has no workspace or panels to act on the app's chords, so its
    /// display sends them to the remote desktop (a tab's display keeps them, see
    /// `widgets::remote_display`).
    #[test]
    fn monitor_window_displays_send_the_apps_chords_to_the_remote_desktop() {
        let mut registry = WindowRegistry::default();
        let mut monitors = MonitorWindows::default();
        let (group, _ids) = open(&mut registry, &mut monitors, TabId::test(1));
        let displays = monitors.displays_mut(group);
        assert_eq!(displays.len(), 2);
        assert!(
            displays
                .iter()
                .all(|display| !display.reserves_app_chords())
        );
        assert!(RemoteDisplay::blank().reserves_app_chords());
    }

    /// The display of window `id` as a hosted window message (`input` of `None` is a click).
    fn message_of(monitors: &MonitorWindows, id: window::Id, input: Option<LocalInput>) -> Message {
        let display = &monitors.windows[&id].display;
        Message::for_test(
            id,
            match input {
                Some(input) => display.input_message(input),
                None => display.click_message(),
            },
        )
    }

    fn bar_message(id: window::Id, action: action_bar::Action<ExitFullscreen>) -> Message {
        Message::bar_for_test(id, action_bar::Message::Pressed(action))
    }

    fn bar_buttons(monitors: &MonitorWindows, id: window::Id, sends_keys: bool) -> Vec<String> {
        collect::<ControlName, Message>(monitors.view(id, sends_keys).expect("a view"))
            .into_iter()
            .map(|name| name.name)
            .collect()
    }

    #[test]
    fn every_monitor_window_opens_with_the_full_screen_bar_exit_first() {
        let mut registry = WindowRegistry::default();
        let mut monitors = MonitorWindows::default();
        let (_group, ids) = open(&mut registry, &mut monitors, TabId::test(1));
        for id in ids {
            let bar = &monitors.windows[&id].bar;
            assert!(bar.is_fullscreen() && bar.is_expanded(), "{id:?}");
            let names = bar_buttons(&monitors, id, true);
            assert_eq!(
                names.first().map(String::as_str),
                Some(strings::ACTION_BAR_EXIT_FULLSCREEN),
                "{names:?}"
            );
            let chord = strings::key_combo_label(KeyCombo::CtrlAltDel);
            assert!(names.iter().any(|name| name == chord), "{names:?}");
        }
    }

    #[test]
    fn a_monitor_window_of_a_tab_that_sends_no_keys_holds_exit_full_screen_alone() {
        let mut registry = WindowRegistry::default();
        let mut monitors = MonitorWindows::default();
        let (_group, ids) = open(&mut registry, &mut monitors, TabId::test(1));
        for id in ids {
            assert_eq!(
                bar_buttons(&monitors, id, false),
                [strings::ACTION_BAR_EXIT_FULLSCREEN],
                "{id:?}"
            );
        }
    }

    #[test]
    fn the_owning_tabs_action_bar_flag_decides_the_chords_of_its_monitor_windows() {
        let mut registry = WindowRegistry::default();
        let mut monitors = MonitorWindows::default();
        let (hidden, hidden_ids) = open(&mut registry, &mut monitors, TabId::test(1));
        let (shown, shown_ids) = open(&mut registry, &mut monitors, TabId::test(2));
        let chord = strings::key_combo_label(KeyCombo::CtrlAltDel);
        let shows_chord = |monitors: &MonitorWindows, id| {
            bar_buttons(monitors, id, true)
                .iter()
                .any(|name| name == chord)
        };
        monitors.set_action_bar(hidden, false);
        monitors.set_action_bar(shown, true);

        assert!(!shows_chord(&monitors, hidden_ids[0]));
        assert!(shows_chord(&monitors, shown_ids[0]));
        assert_eq!(
            bar_buttons(&monitors, hidden_ids[0], true),
            [strings::ACTION_BAR_EXIT_FULLSCREEN],
            "Exit full screen stays"
        );

        monitors.set_action_bar(hidden, true);
        assert!(
            shows_chord(&monitors, hidden_ids[1]),
            "a changed flag reaches it"
        );
    }

    #[test]
    fn exit_full_screen_on_one_monitor_window_closes_the_group() {
        let mut registry = WindowRegistry::default();
        let mut monitors = MonitorWindows::default();
        let (group, ids) = open(&mut registry, &mut monitors, TabId::test(1));
        for id in &ids {
            registry.opened(*id);
        }
        let exit = bar_message(ids[1], action_bar::Action::Lead(ExitFullscreen));
        let (sent, _task) = monitors.update(&mut registry, exit);
        assert!(sent.is_none(), "nothing for the remote desktop");
        for id in &ids {
            assert_eq!(
                registry.info(*id).map(|info| info.lifecycle),
                Some(Lifecycle::Closing),
                "{id:?}"
            );
        }
        for id in ids {
            registry.closed(id);
            let _: Task<()> = monitors.closed(&mut registry, id);
        }
        assert_eq!(monitors.take_closed(), [group]);
    }

    #[test]
    fn a_chord_from_a_monitor_window_goes_to_the_owner_as_its_keys_unless_a_dialog_is_open() {
        let mut registry = WindowRegistry::default();
        let mut monitors = MonitorWindows::default();
        let tab = TabId::test(4);
        let (_group, ids) = open(&mut registry, &mut monitors, tab);
        let send = || bar_message(ids[0], action_bar::Action::Send(KeyCombo::CtrlAltDel));

        let (sent, _task) = monitors.update(&mut registry, send());
        let Some((owner, remote_display::Event::Input(events))) = sent else {
            panic!("{sent:?}");
        };
        assert_eq!(owner, tab);
        assert_eq!(events, KeyCombo::CtrlAltDel.events());

        monitors.set_modal(true);
        let (sent, _task) = monitors.update(&mut registry, send());
        assert!(sent.is_none(), "held back like the display's own input");
    }

    fn key_press() -> LocalInput {
        LocalInput::KeyPressed {
            scancode: Some(transitus_display::Scancode::SHIFT_LEFT),
            text: None,
            altgraph: false,
            repeat: false,
        }
    }

    #[test]
    fn a_monitor_windows_focus_events_reach_only_its_own_display() {
        let mut registry = WindowRegistry::default();
        let mut monitors = MonitorWindows::default();
        let tab = TabId::test(1);
        let (_group, ids) = open(&mut registry, &mut monitors, tab);
        let (first, second) = (ids[0], ids[1]);
        for id in [first, second] {
            let click = message_of(&monitors, id, None);
            let (_, _task) = monitors.update(&mut registry, click);
        }
        let press = message_of(&monitors, first, Some(key_press()));
        let (_, _task) = monitors.update(&mut registry, press);
        monitors.take_keyboard_gained();

        let released = monitors.set_window_active(first, false);

        let Some((owner, remote_display::Event::Input(events))) = released else {
            panic!("{released:?}");
        };
        assert_eq!(owner, tab);
        assert!(matches!(events.as_slice(), [RemoteInputEvent::Key(key)] if !key.pressed));
        assert!(!monitors.windows[&first].display.has_keyboard());
        assert!(monitors.windows[&second].display.has_keyboard());
        assert_eq!(monitors.set_window_active(first, false), None, "only once");

        assert_eq!(monitors.set_window_active(first, true), None);
        assert!(monitors.windows[&first].display.has_keyboard());
        assert_eq!(
            monitors.take_keyboard_gained(),
            [tab],
            "it came back to the front"
        );
    }

    #[test]
    fn a_modal_dialog_holds_every_monitor_window_back_and_releases_held_keys_once() {
        let mut registry = WindowRegistry::default();
        let mut monitors = MonitorWindows::default();
        let tab = TabId::test(1);
        let (_group, ids) = open(&mut registry, &mut monitors, tab);
        let (first, second) = (ids[0], ids[1]);
        let click = message_of(&monitors, first, None);
        let (_, _task) = monitors.update(&mut registry, click);
        let press = message_of(&monitors, first, Some(key_press()));
        let (sent, _task) = monitors.update(&mut registry, press);
        assert!(sent.is_some(), "a clicked display takes keys");

        let released = monitors.set_modal(true);
        assert_eq!(released.len(), 1, "only the display that held keys");
        let (window, owner, event) = &released[0];
        assert_eq!((*window, *owner), (first, tab));
        assert!(matches!(
            event,
            remote_display::Event::Input(events)
                if matches!(events.as_slice(), [RemoteInputEvent::Key(key)] if !key.pressed)
        ));
        assert!(monitors.set_modal(true).is_empty(), "not released twice");

        for id in [first, second] {
            for input in [
                Some(key_press()),
                Some(LocalInput::PointerMoved { x: 1, y: 1 }),
                None,
            ] {
                let message = message_of(&monitors, id, input);
                let (sent, _task) = monitors.update(&mut registry, message);
                assert!(sent.is_none(), "nothing reaches the remote desktop");
            }
            assert!(!monitors.windows[&id].display.has_keyboard());
        }
        drop(monitors.view(first, true));

        assert!(monitors.set_modal(false).is_empty());
        let press = message_of(&monitors, first, Some(key_press()));
        let (sent, _task) = monitors.update(&mut registry, press);
        assert!(
            sent.is_none(),
            "closing the dialog does not claim the keyboard"
        );
        let click = message_of(&monitors, first, None);
        let _ = monitors.update(&mut registry, click);
        let press = message_of(&monitors, first, Some(key_press()));
        let (sent, _task) = monitors.update(&mut registry, press);
        assert!(sent.is_some(), "a click on the display resumes input");
    }

    #[test]
    fn a_held_owners_windows_send_nothing_until_the_run_lets_go_even_after_a_modal_closes() {
        use crate::credential_origin::probe::texts;

        let mut registry = WindowRegistry::default();
        let mut monitors = MonitorWindows::default();
        let (held, other) = (TabId::test(1), TabId::test(2));
        let (_, held_ids) = open(&mut registry, &mut monitors, held);
        let (_, other_ids) = open(&mut registry, &mut monitors, other);
        let typed = |monitors: &mut MonitorWindows, registry: &mut WindowRegistry, id| {
            let click = message_of(monitors, id, None);
            let _ = monitors.update(registry, click);
            let press = message_of(monitors, id, Some(key_press()));
            monitors.update(registry, press).0.is_some()
        };
        let chord = |monitors: &mut MonitorWindows, registry: &mut WindowRegistry, id| {
            let press = bar_message(id, action_bar::Action::Send(KeyCombo::CtrlAltDel));
            monitors.update(registry, press).0.is_some()
        };
        assert!(typed(&mut monitors, &mut registry, held_ids[0]));

        let released = monitors.set_held([held].into());
        assert_eq!(released.len(), 1, "only the display that held keys");
        let (window, owner, event) = &released[0];
        assert_eq!((*window, *owner), (held_ids[0], held));
        assert!(matches!(
            event,
            remote_display::Event::Input(events)
                if matches!(events.as_slice(), [RemoteInputEvent::Key(key)] if !key.pressed)
        ));
        assert!(monitors.set_held([held].into()).is_empty(), "unchanged");

        for id in held_ids.iter().copied() {
            assert!(!typed(&mut monitors, &mut registry, id), "{id:?}");
            assert!(!chord(&mut monitors, &mut registry, id), "{id:?}");
        }
        assert!(
            texts(monitors.view(held_ids[0], true).expect("a view"))
                .iter()
                .any(|text| text == strings::SCRIPT_HOLD_BANNER)
        );
        assert!(
            typed(&mut monitors, &mut registry, other_ids[0]),
            "the other owner's"
        );
        assert!(chord(&mut monitors, &mut registry, other_ids[1]));

        // A dialog coming and going leaves the hold in place.
        monitors.set_modal(true);
        monitors.set_modal(false);
        assert!(!typed(&mut monitors, &mut registry, held_ids[1]));

        assert!(monitors.set_held(BTreeSet::new()).is_empty());
        assert!(
            typed(&mut monitors, &mut registry, held_ids[1]),
            "input flows again"
        );
        assert!(chord(&mut monitors, &mut registry, held_ids[1]));
    }

    #[test]
    fn monitor_windows_opened_for_a_held_owner_start_held_back() {
        let mut registry = WindowRegistry::default();
        let mut monitors = MonitorWindows::default();
        let tab = TabId::test(1);
        monitors.set_held([tab].into());
        let (_group, ids) = open(&mut registry, &mut monitors, tab);

        let click = message_of(&monitors, ids[0], None);
        let _ = monitors.update(&mut registry, click);
        assert!(!monitors.windows[&ids[0]].display.has_keyboard());
    }

    #[test]
    fn monitor_windows_opened_under_a_modal_dialog_start_held_back() {
        let mut registry = WindowRegistry::default();
        let mut monitors = MonitorWindows::default();
        monitors.set_modal(true);
        let (_group, ids) = open(&mut registry, &mut monitors, TabId::test(1));

        let click = message_of(&monitors, ids[0], None);
        let _ = monitors.update(&mut registry, click);
        assert!(!monitors.windows[&ids[0]].display.has_keyboard());
    }

    #[test]
    fn screens_map_to_layout_monitors_in_order_and_extra_screens_fall_back_to_none() {
        let layout = layout();
        let assigned = assign_monitors(Some(&layout), 3);
        // The primary comes first in a layout, then the monitor to its left.
        assert_eq!(assigned[0].map(|m| m.x), Some(0));
        assert_eq!(assigned[1].map(|m| m.x), Some(-1280));
        assert!(assigned[2].is_none(), "no third monitor");
        assert!(assign_monitors(None, 2).iter().all(Option::is_none));
    }

    #[test]
    fn screen_windows_open_with_their_own_origin_and_without_a_monitor() {
        let mut registry = WindowRegistry::default();
        let mut monitors = MonitorWindows::default();
        let layout = layout();
        let framebuffer =
            || SharedFramebuffer::new(transitus_display::Framebuffer::new(8, 4).unwrap());
        let screens = vec![
            ScreenWindow {
                monitor: Some(layout.primary().clone()),
                origin: (0, 0),
                scale: ScaleMode::Smart,
                framebuffer: framebuffer(),
            },
            ScreenWindow {
                monitor: None,
                origin: (8, 2),
                scale: ScaleMode::Smart,
                framebuffer: framebuffer(),
            },
        ];
        let (group, _task) = monitors.open_screens(&mut registry, TabId::test(1), screens, 1.0);

        assert_eq!(registry.ids_with_role(WindowRole::RemoteMonitor).count(), 2);
        let moved: Vec<_> = monitors
            .displays_mut(group)
            .into_iter()
            .map(|display| {
                let input = display.input_mut();
                input.map(LocalInput::FocusGained(
                    transitus_display::Modifiers::default(),
                ));
                input.map(LocalInput::PointerMoved { x: 1, y: 1 })
            })
            .collect();
        assert_eq!(
            moved,
            [
                vec![RemoteInputEvent::PointerMove { x: 1, y: 1 }],
                vec![RemoteInputEvent::PointerMove { x: 9, y: 3 }],
            ]
        );
    }

    #[test]
    fn closing_one_window_closes_the_group_and_reports_it_once_all_are_gone() {
        let mut registry = WindowRegistry::default();
        let mut monitors = MonitorWindows::default();
        let (group, ids) = open(&mut registry, &mut monitors, TabId::test(1));
        for id in &ids {
            registry.opened(*id);
        }

        // The user closes the second window: the first is asked to close.
        registry.closed(ids[1]);
        let _: Task<()> = monitors.closed(&mut registry, ids[1]);
        assert_eq!(
            registry.info(ids[0]).map(|info| info.lifecycle),
            Some(Lifecycle::Closing)
        );
        assert!(monitors.take_closed().is_empty(), "one window is left");

        registry.closed(ids[0]);
        let _: Task<()> = monitors.closed(&mut registry, ids[0]);
        assert_eq!(monitors.take_closed(), [group]);
        assert!(monitors.take_closed().is_empty(), "reported once");
        assert!(monitors.displays_mut(group).is_empty());
    }

    #[test]
    fn a_newer_group_of_the_same_tab_is_not_touched_by_the_old_one_closing() {
        let mut registry = WindowRegistry::default();
        let mut monitors = MonitorWindows::default();
        let tab = TabId::test(1);
        let (old, old_ids) = open(&mut registry, &mut monitors, tab);
        let _: Task<()> = monitors.close_group(&mut registry, old);
        let (new, new_ids) = open(&mut registry, &mut monitors, tab);
        assert_ne!(old, new);

        for id in old_ids {
            registry.closed(id);
            let _: Task<()> = monitors.closed(&mut registry, id);
        }
        assert_eq!(monitors.take_closed(), [old]);
        assert_eq!(monitors.displays_mut(new).len(), 2);
        assert!(new_ids.iter().all(|id| {
            registry
                .info(*id)
                .is_some_and(|info| info.lifecycle == Lifecycle::Opening)
        }));
    }
}
