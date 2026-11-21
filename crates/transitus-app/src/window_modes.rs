//! Window modes: Central (one main window with tabs and tiles, SecureCRT-like) and Session list
//! (a main window listing sessions, each connected session in its own window, Remmina-like),
//! and the windows both open. Built on the primitives in `windows`.
//!
//! # Model
//!
//! - The **main window** always exists; closing it exits the app (see Teardown). In Central
//!   mode it hosts the main [`Workspace`] next to the panels; in Session-list mode it shows the
//!   session tree as its content and has no workspace.
//! - Every other window is a **workspace window** with its own [`Workspace`]: a tab dragged out
//!   of any window, or a session opened in Session-list mode. It looks the same in both modes,
//!   so switching modes never touches these windows and never duplicates one.
//! - **Monitor windows** show one monitor of a remote desktop each, grouped per
//!   session tab (`monitor_windows`); they have no workspace, and mode switches never touch
//!   them.
//! - All workspaces share one escape policy (the same settings and admin gating as the main
//!   window, no per-window bypass) and one [`LiveTracker`], so a tab stays counted when it
//!   moves between windows.
//!
//! # Opening sessions
//!
//! [`WindowModes::open_session`] puts a session where the mode wants it: a tab in the main
//! window (Central) or a new window (Session list), unless [`WindowModes::set_open_target`]
//! names a window (a tile's connect prompt), which then takes it. Tabs keep their [`TabId`] when they move
//! between windows, so find them with [`WindowModes::find_tab`] or
//! [`WindowModes::terminal_mut`] rather than remembering a window. Drain
//! [`WindowModes::take_events`] after every update: it carries every window's
//! `TerminalResized` and `TabClosed`, tagged with the window.
//!
//! # Dragging a tab out
//!
//! Releasing a dragged tab outside its window (the workspace's `TabDraggedOut`, with the last
//! pointer position) moves the tab, with its live content, where [`WindowModes::drop_spot`]
//! says: into the main or workspace window under the pointer, else into a new workspace window
//! opened under the pointer. A release back over its own window, under a modal dialog or after
//! Escape moves nothing. The window under the pointer is found from the positions windows
//! report ([`WindowRegistry::window_at`]); Wayland reports none, so there every drop opens a
//! new window that the compositor places, and the tab menu's Move to window is the way into
//! another window. The rules are [`WindowModes::move_tab`]'s, shared with the tab menu: the
//! only tab of a workspace window does not move to a new window (it would only recreate the
//! same window) but may move into another window, which closes the emptied one; the main
//! window may give away its last tab and stays open with an empty tile.
//!
//! While the pointer is outside, the source workspace says in words where the tab would go and
//! the window it would move into outlines its workspace (`DropCues`). On Windows the target
//! gets no pointer events during the drag, so the cues follow the source's pointer. A drop that
//! would be ignored or refused shows no cue.
//!
//! # Full screen
//!
//! Full screen is a window's: Ctrl+Alt+Enter in a tab's remote display (and the action bar's
//! Exit full screen, which asks the display the same way) toggles the display's window, here
//! rather than in the session hosts, and the window remembers it. Every remote tab of the
//! window hears the change ([`FullscreenChange`] as a chrome message) and swaps its folded
//! action bar for the full-screen bar; a tab that joins a full-screen window (its chrome
//! attached there) gets the full-screen bar folded, and a tab dragged out of one gets its
//! folded bar back. A monitor window is full screen by itself and handles its own exit
//! (`monitor_windows`).
//!
//! # Switching modes (a deliberate, tested decision)
//!
//! - Central to Session list: the main window's tabs are closed (each reports `TabClosed`, so
//!   its session is torn down) and the main workspace is dropped. Because that ends sessions,
//!   the switch waits for the user's confirmation when the main window has any tab. The saved
//!   Central layout is left on disk, so switching back offers to restore it.
//! - Session list to Central: a fresh main workspace is created (offering the saved layout);
//!   nothing is closed, so no confirmation is asked.
//! - Workspace windows are untouched either way. The setting is saved before the running app
//!   switches; a locked (administrator) or unsaved mode does not switch.
//!
//! # Teardown
//!
//! - Closing a workspace window (its close button, or its last tab closing) drops its
//!   workspace: every tab reports `TabClosed` and its terminal and scrollback are freed.
//! - Closing the main window exits the app in both modes: every window's tabs report
//!   `TabClosed` and are dropped, then the daemon exits. The main window's saved layout is kept.
//!   A session list with no main window would leave no way to open sessions, so the app never
//!   runs without it.
//!
//! Focus after a close, per-window scale factors and what iced does not offer are described in
//! `windows`.

// The session API (`open_session`, `find_tab`, `terminal_mut`) is complete before the session layer calls
// it, and the queries serve RDP and VNC multi-monitor.
#![allow(
    dead_code,
    reason = "host API for the session layer, RDP multi-monitor and VNC multi-monitor"
)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use iced::widget::space;
use iced::{Element, Point, Size, Subscription, Task, Vector, window};
use transitus_core::model::RdpBarPosition;
use transitus_core::settings::{TitleBarStyle, WindowMode};
use transitus_display::Monitor;
use transitus_term::security_gate::SharedEscapePolicy;

use crate::child_window::{ChildKind, ChildWindows, Surroundings};
use crate::dialogs::home::DialogOwner;
use crate::dialogs::popup::{self, Popup};
use crate::files::FilesTab;
use crate::monitor_windows::{self, MonitorGroup, MonitorWindows};
use crate::monitors;
use crate::settings_screen::SettingsModel;
use crate::strings;
use crate::title_bar::{self, Command, Grip, TitleBar};
use crate::widgets::action_bar::FullscreenChange;
use crate::widgets::remote_display::{self, RemoteDisplay};
use crate::widgets::script_hold::ScriptHold;
use crate::widgets::terminal::{Terminal, TerminalTheme};
use crate::window_state::{Geometry, Placement};
use crate::windows::{self, ClosedWindow, Lifecycle, WindowRegistry, WindowRequest, WindowRole};
use crate::workspace::{
    self, Chrome, ChromeMessage, Content, LiveTracker, SavedWindow, SavedWindows, Tab, TabId,
    TitleRule, WindowsStore, Workspace,
};

/// The kind of the mode-switch popup. Its Cancel button is the safe answer, so it is the button
/// that takes keyboard focus when the question appears (see [`focus_question`]).
const MODE_SWITCH_POPUP: &str = "mode-switch";

/// Moves keyboard focus to the mode-switch question's Cancel button. The question interrupts
/// the user with a decision that closes tabs, so it takes focus when it appears; Cancel is the
/// non-destructive answer, so an Enter typed in passing never confirms it.
pub fn focus_question<M: Send + 'static>() -> Task<M> {
    popup::focus(MODE_SWITCH_POPUP)
}

/// The kind of the exit popup, shown when the main window is closed with sessions active.
const EXIT_POPUP: &str = "exit-sessions";

/// Moves keyboard focus to the exit question's Cancel button, so an Enter typed in passing keeps
/// the app open.
pub fn focus_exit_question<M: Send + 'static>() -> Task<M> {
    popup::focus(EXIT_POPUP)
}

const MAIN_WINDOW_SIZE: Size = Size::new(1440.0, 900.0);
const MAIN_WINDOW_MIN_SIZE: Size = Size::new(640.0, 400.0);
const WORKSPACE_WINDOW_SIZE: Size = Size::new(1100.0, 740.0);
const WORKSPACE_WINDOW_MIN_SIZE: Size = Size::new(480.0, 320.0);
/// Where the pointer sits in a window opened by dropping a tab on the desktop, from the
/// window's top-left corner: over its title bar, so the window can be dragged on at once.
const DROP_GRAB_OFFSET: Vector = Vector::new(60.0, 12.0);

/// Window lifecycle, every window's workspace messages and the mode-switch confirmation.
#[derive(Clone, Debug)]
pub enum Message {
    /// A window opened, closed, gained or lost focus, or changed scale.
    Window(windows::Message),
    /// A message for the workspace of that window.
    Workspace(window::Id, workspace::Message),
    ConfirmModeSwitch,
    CancelModeSwitch,
    /// The user accepted closing the application with sessions active.
    ConfirmExit,
    CancelExit,
    /// A display message from a monitor window (`monitor_windows`).
    Monitor(monitor_windows::Message),
    /// The title bar the app draws on that window (`title_bar`).
    TitleBar(window::Id, title_bar::Message),
}

impl Message {
    /// Whether this only moves the pointer over a remote display.
    pub fn is_pointer_move(&self) -> bool {
        matches!(self, Self::Workspace(_, message) if message.is_pointer_move())
    }

    /// Whether this is a click into the workspace of `window`, which takes keyboard focus
    /// back from a focused panel there.
    pub fn claims_keyboard_of(&self, window: window::Id) -> bool {
        matches!(self, Self::Workspace(id, message) if *id == window && message.claims_keyboard())
    }

    /// Whether this says `window` lost keyboard focus.
    pub fn unfocuses(&self, window: window::Id) -> bool {
        matches!(
            self,
            Self::Window(windows::Message::Event(id, window::Event::Unfocused)) if *id == window
        )
    }

    /// Whether this is the pointer entering a tab strip of the workspace of `window`.
    pub fn enters_tab_strip_of(&self, window: window::Id) -> bool {
        matches!(self, Self::Workspace(id, message) if *id == window && message.is_tab_strip_entry())
    }
}

/// What [`WindowModes::request_mode`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModeDecision {
    /// Already in that mode.
    Unchanged,
    Switched,
    /// Waiting for the user: switching would close this many tabs.
    NeedsConfirmation {
        tabs: usize,
    },
    /// The setting could not be saved (locked by policy or a write error), so nothing changed.
    Refused,
}

/// Where [`WindowModes::open_session`] put a session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionPlacement {
    pub window: window::Id,
    pub tab: TabId,
}

/// Where [`WindowModes::move_tab`] puts a tab.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MoveTarget {
    /// A window opened for the tab.
    New,
    /// An open main or workspace window.
    Window(window::Id),
}

/// Where a tab released outside its window lands ([`WindowModes::drop_spot`]).
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum DropSpot {
    /// Back over its own window: nothing moves.
    Source,
    /// Over another window that holds tabs.
    Window(window::Id),
    /// Over no such window: a new window, opened under the pointer at this logical desktop
    /// point when it is known.
    Desktop(Option<Point>),
}

/// The windows showing where a tab dragged out of `source` would land: `source` says so in
/// words and `target`, the window it would move into, is outlined.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct DropCues {
    source: window::Id,
    target: Option<window::Id>,
}

/// What closing the main window would end: the question waits on the user while either is
/// non-zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PendingExit {
    /// Sessions that are connected or connecting.
    pub sessions: usize,
    /// Editor windows holding changes that are not saved.
    pub unsaved: usize,
}

/// The windows of the app and the mode that arranges them. See the module docs.
pub struct WindowModes {
    mode: WindowMode,
    registry: WindowRegistry,
    main: window::Id,
    /// `Some` exactly in Central mode.
    main_workspace: Option<Workspace>,
    /// One workspace per workspace window.
    windows: BTreeMap<window::Id, Workspace>,
    tracker: LiveTracker,
    escape_policy: SharedEscapePolicy,
    /// Where the main workspace saves its layout; `None` in tests that never touch the disk.
    config_dir: Option<PathBuf>,
    /// Where the secondary windows are saved (Central mode only).
    windows_store: Option<WindowsStore>,
    /// The secondary windows as last written, to skip saves when nothing changed.
    saved_windows: Option<SavedWindows>,
    /// Secondary windows of an earlier run, waiting for [`Self::reopen_saved_windows`]; nothing
    /// is saved meanwhile, so they are not lost.
    pending_windows: Vec<SavedWindow>,
    /// A switch waiting for the user's confirmation.
    pending_switch: Option<WindowMode>,
    /// A close of the main window waiting for the user's confirmation, with what it would end.
    pending_exit: Option<PendingExit>,
    /// Whether closing the main window waits for the app to say the exit may go on.
    exit_hold: bool,
    /// The main window was asked to close while [`Self::hold_exit`] was on.
    exit_requested: bool,
    /// Workspace events for the session integration, tagged with their window.
    events: Vec<(window::Id, workspace::Event)>,
    /// The main window closed; the app is exiting.
    shutting_down: bool,
    /// Per-monitor remote display windows.
    monitors: MonitorWindows,
    /// Main and workspace windows in full screen (see the module docs).
    fullscreen: BTreeSet<window::Id>,
    /// A modal dialog is open ([`WindowModes::set_modal`]); workspaces created meanwhile start
    /// without the keyboard too.
    modal: bool,
    /// A press on a title bar that becomes a drag when the pointer moves.
    grip: Grip,
    /// The remembered sizes of the dialog windows (settings, session properties).
    children: ChildWindows,
    /// The window the sessions opened now go to ([`WindowModes::set_open_target`]).
    open_target: Option<window::Id>,
    /// The cues shown for a tab dragged outside its window.
    drop_cues: Option<DropCues>,
}

impl WindowModes {
    /// Starts in `mode`, returning the task that opens the main window.
    pub fn new(mode: WindowMode, escape_policy: SharedEscapePolicy) -> (Self, Task<Message>) {
        Self::with_title_bar(
            mode,
            TitleBarStyle::default(),
            escape_policy,
            ChildWindows::default(),
        )
    }

    /// Starts in `mode` with title bar `title_bar` and the window geometry `children` loaded,
    /// returning the task that opens the main window where it was last (see
    /// [`Self::main_request`]).
    pub fn with_title_bar(
        mode: WindowMode,
        title_bar: TitleBarStyle,
        escape_policy: SharedEscapePolicy,
        children: ChildWindows,
    ) -> (Self, Task<Message>) {
        let mut registry = WindowRegistry::with_title_bar(title_bar);
        let request = Self::main_request(&children, monitors::local_monitors);
        let (main, open) = registry.open(WindowRole::Main, &request);
        let tracker = LiveTracker::default();
        let main_workspace = (mode == WindowMode::Central)
            .then(|| Workspace::with_tracker(escape_policy.clone(), tracker.clone()));
        let modes = Self {
            mode,
            registry,
            main,
            main_workspace,
            windows: BTreeMap::new(),
            tracker,
            escape_policy,
            config_dir: None,
            windows_store: None,
            saved_windows: None,
            pending_windows: Vec::new(),
            pending_switch: None,
            pending_exit: None,
            exit_hold: false,
            exit_requested: false,
            events: Vec::new(),
            shutting_down: false,
            monitors: MonitorWindows::default(),
            fullscreen: BTreeSet::new(),
            modal: false,
            grip: Grip::default(),
            children,
            open_target: None,
            drop_cues: None,
        };
        (modes, open.discard())
    }

    /// How the main window opens: as it was left when that fits the monitors, else centered on
    /// the primary one (see [`crate::window_state::Geometry::resolve`]); the default size on
    /// the first run.
    fn main_request(
        children: &ChildWindows,
        monitors: impl FnOnce() -> Vec<Monitor>,
    ) -> WindowRequest {
        let placement = match children.saved_main() {
            Some(saved) => {
                let monitors = monitors();
                tracing::debug!(
                    saved_position = ?saved.position,
                    saved_size = ?saved.size,
                    saved_scale = ?saved.scale,
                    saved_maximized = saved.maximized,
                    monitors = ?monitors
                        .iter()
                        .map(|m| (m.x, m.y, m.width, m.height, m.scale, m.primary))
                        .collect::<Vec<_>>(),
                    "main window saved geometry"
                );
                let placement = saved.resolve(&monitors, MAIN_WINDOW_SIZE, MAIN_WINDOW_MIN_SIZE);
                tracing::debug!(?placement, "main window placement");
                placement
            }
            None => Placement::opening(MAIN_WINDOW_SIZE),
        };
        WindowRequest::restored(placement, MAIN_WINDOW_MIN_SIZE).asking_before_close()
    }

    /// Saves and restores the main workspace's layout in `config_dir` (now and after every
    /// switch to Central mode). In Central mode it also reads the secondary windows an earlier
    /// run left; [`Self::reopen_saved_windows`] opens them.
    pub fn load_persisted(&mut self, config_dir: &Path) {
        self.config_dir = Some(config_dir.to_owned());
        if let Some(workspace) = &mut self.main_workspace {
            workspace.load_persisted(config_dir);
        }
        if self.mode == WindowMode::Central {
            match WindowsStore::open(config_dir) {
                Ok(store) => {
                    self.pending_windows = store.load().windows;
                    self.windows_store = Some(store);
                }
                Err(err) => {
                    tracing::warn!(error = %err, "secondary windows cannot be stored");
                }
            }
        }
    }

    /// Writes the main workspace's layout and the secondary windows now, for a close that skips
    /// the usual save.
    pub fn save_layout_now(&mut self) {
        if let Some(workspace) = &mut self.main_workspace {
            workspace.persist_now();
        }
        self.persist_windows(true);
    }

    /// Opens the secondary windows [`Self::load_persisted`] read, each where it was (see
    /// [`Geometry::resolve`]) and offering to restore its tabs like the main window does.
    pub fn reopen_saved_windows(&mut self) -> Task<Message> {
        self.reopen_windows_on(monitors::local_monitors)
    }

    fn reopen_windows_on(&mut self, monitors: impl FnOnce() -> Vec<Monitor>) -> Task<Message> {
        let saved = std::mem::take(&mut self.pending_windows);
        if saved.is_empty() {
            return Task::none();
        }
        let monitors = monitors();
        let mut tasks = Vec::new();
        for window in saved {
            let request = Self::saved_window_request(window.geometry, &monitors);
            let (id, open) = self.registry.open(WindowRole::Workspace, &request);
            let mut workspace = Workspace::empty(self.escape_policy.clone(), self.tracker.clone());
            workspace.set_modal(self.modal);
            workspace.offer_restore(window.layout());
            self.windows.insert(id, workspace);
            tasks.push(open.discard());
        }
        Task::batch(tasks)
    }

    /// How a secondary window opens: as it was left when that fits the monitors, else by default.
    fn saved_window_request(geometry: Option<Geometry>, monitors: &[Monitor]) -> WindowRequest {
        let placement = match geometry {
            Some(saved) => {
                saved.resolve(monitors, WORKSPACE_WINDOW_SIZE, WORKSPACE_WINDOW_MIN_SIZE)
            }
            None => Placement::opening(WORKSPACE_WINDOW_SIZE),
        };
        WindowRequest::restored(placement, WORKSPACE_WINDOW_MIN_SIZE).asking_before_close()
    }

    /// The secondary windows showing a restore offer the user has not answered.
    pub fn windows_offering_restore(&self) -> Vec<window::Id> {
        self.windows
            .iter()
            .filter(|(_, workspace)| workspace.has_restore_offer())
            .map(|(id, _)| *id)
            .collect()
    }

    /// Writes the secondary windows with their tabs when they changed (`force`: also when only
    /// a window moved). Paused while a restore is pending or offered and during a tab drag, and
    /// outside Central mode and once the app is closing, where the windows are not the user's
    /// layout any more.
    fn persist_windows(&mut self, force: bool) {
        if self.shutting_down || !self.pending_windows.is_empty() {
            return;
        }
        let Some(store) = &self.windows_store else {
            return;
        };
        if self.mode != WindowMode::Central
            || self
                .windows
                .values()
                .any(|workspace| workspace.has_restore_offer() || workspace.drag_state().is_some())
        {
            return;
        }
        let snapshot = SavedWindows {
            windows: self
                .windows
                .iter()
                .filter(|(_, workspace)| workspace.tabs().next().is_some())
                .map(|(id, workspace)| SavedWindow {
                    geometry: self.registry.restored_geometry(*id),
                    root: workspace.snapshot().root,
                })
                .collect(),
            ..SavedWindows::default()
        };
        match &self.saved_windows {
            Some(saved) if *saved == snapshot || (!force && saved.same_layouts(&snapshot)) => {
                return;
            }
            None if snapshot.windows.is_empty() => return,
            _ => {}
        }
        match store.save(&snapshot) {
            Ok(()) => self.saved_windows = Some(snapshot),
            Err(err) => tracing::error!(error = %err, "secondary windows could not be saved"),
        }
    }

    // ---- Queries ----

    pub fn mode(&self) -> WindowMode {
        self.mode
    }

    pub fn main_window(&self) -> window::Id {
        self.main
    }

    /// Every window, its role, scale factor and focus (see `windows`).
    pub fn registry(&self) -> &WindowRegistry {
        &self.registry
    }

    pub fn role(&self, id: window::Id) -> Option<WindowRole> {
        self.registry.role(id)
    }

    /// The main window's workspace; `None` in Session-list mode.
    pub fn main_workspace(&self) -> Option<&Workspace> {
        self.main_workspace.as_ref()
    }

    /// The workspace shown in window `id`.
    pub fn workspace(&self, id: window::Id) -> Option<&Workspace> {
        if id == self.main {
            self.main_workspace.as_ref()
        } else {
            self.windows.get(&id)
        }
    }

    pub fn workspace_mut(&mut self, id: window::Id) -> Option<&mut Workspace> {
        if id == self.main {
            self.main_workspace.as_mut()
        } else {
            self.windows.get_mut(&id)
        }
    }

    /// Every workspace with its window, the main one first.
    pub fn workspaces(&self) -> impl Iterator<Item = (window::Id, &Workspace)> {
        let main = self.main;
        self.main_workspace
            .iter()
            .map(move |workspace| (main, workspace))
            .chain(self.windows.iter().map(|(id, workspace)| (*id, workspace)))
    }

    /// The window holding tab `tab`.
    pub fn find_tab(&self, tab: TabId) -> Option<window::Id> {
        self.workspaces()
            .find(|(_, workspace)| workspace.contains_tab(tab))
            .map(|(id, _)| id)
    }

    /// The window that draws a dialog for `owner`: always a main or workspace window.
    pub fn window_for(&self, owner: DialogOwner) -> window::Id {
        match owner {
            DialogOwner::Tab(tab) => self.find_tab(tab).unwrap_or(self.main),
            DialogOwner::Recent => self
                .registry
                .recent_first()
                .into_iter()
                .find(|id| {
                    matches!(
                        self.registry.role(*id),
                        Some(WindowRole::Main | WindowRole::Workspace)
                    )
                })
                .unwrap_or(self.main),
        }
    }

    /// The terminal of tab `tab`, in whichever window it is.
    pub fn terminal_mut(&mut self, tab: TabId) -> Option<&mut Terminal> {
        let window = self.find_tab(tab)?;
        self.workspace_mut(window)?.terminal_mut(tab)
    }

    /// Binds tab `tab` to the session key `session` and shows `title` as its name, in whichever
    /// window it is, keeping its content. Returns whether the tab exists.
    pub fn rebind_tab_session(&mut self, tab: TabId, session: String, title: &str) -> bool {
        let Some(window) = self.find_tab(tab) else {
            return false;
        };
        self.workspace_mut(window)
            .is_some_and(|workspace| workspace.rebind_tab_session(tab, session, title))
    }

    /// Sets the title rule of tab `tab`, in whichever window it is; nothing for a missing tab.
    pub fn set_tab_title_rule(&mut self, tab: TabId, rule: TitleRule) {
        if let Some(window) = self.find_tab(tab)
            && let Some(workspace) = self.workspace_mut(window)
        {
            workspace.set_tab_title_rule(tab, rule);
        }
    }

    /// Saves the monitors tab `tab` is split over with the layout (empty: not split).
    pub fn set_tab_split_monitors(&mut self, tab: TabId, monitors: Vec<[i32; 4]>) {
        if let Some(window) = self.find_tab(tab)
            && let Some(workspace) = self.workspace_mut(window)
        {
            workspace.set_tab_split_monitors(tab, monitors);
        }
    }

    /// The monitors tab `tab` was saved as split over; empty when it was not.
    pub fn tab_split_monitors(&self, tab: TabId) -> Vec<[i32; 4]> {
        self.find_tab(tab)
            .and_then(|window| self.workspace(window))
            .and_then(|workspace| workspace.tabs().find(|shown| shown.id() == tab))
            .map(|shown| shown.split_monitors().to_vec())
            .unwrap_or_default()
    }

    /// The display and the chrome of remote display tab `tab`, in whichever window it is, when
    /// its chrome is a `T`.
    pub fn display_tab_mut<T: Chrome>(
        &mut self,
        tab: TabId,
    ) -> Option<(&mut RemoteDisplay, &mut T)> {
        let window = self.find_tab(tab)?;
        self.workspace_mut(window)?.display_tab_mut(tab)
    }

    /// The file-manager tab `tab`, in whichever window it is.
    pub fn files_tab(&self, tab: TabId) -> Option<&FilesTab> {
        self.workspace(self.find_tab(tab)?)?.files(tab)
    }

    /// The file-manager tab `tab`, in whichever window it is.
    pub fn files_tab_mut(&mut self, tab: TabId) -> Option<&mut FilesTab> {
        let window = self.find_tab(tab)?;
        self.workspace_mut(window)?.files_mut(tab)
    }

    /// Every file-manager tab of every window.
    pub fn files_tabs(&self) -> impl Iterator<Item = (TabId, &FilesTab)> {
        self.workspaces()
            .flat_map(|(_, workspace)| workspace.tabs())
            .filter_map(|tab| Some((tab.id(), tab.content().files()?)))
    }

    /// The window of the file-manager tab whose own id is `id` ([`FilesTab::id`]).
    fn window_of_files(&self, id: u64) -> Option<window::Id> {
        self.workspaces()
            .find(|(_, workspace)| {
                workspace
                    .tabs()
                    .any(|tab| tab.content().files().is_some_and(|files| files.id() == id))
            })
            .map(|(window, _)| window)
    }

    /// Puts a protocol's chrome on remote display tab `tab`, in whichever window it is; in a
    /// full-screen window it hears so at once.
    pub fn attach_chrome(&mut self, tab: TabId, chrome: Box<dyn Chrome>) -> bool {
        let Some(window) = self.find_tab(tab) else {
            return false;
        };
        let attached = self
            .workspace_mut(window)
            .is_some_and(|workspace| workspace.attach_chrome(tab, chrome));
        if attached && self.fullscreen.contains(&window) {
            // Joining opens no bar, so there is no timer to keep.
            let _ = self.tell_fullscreen(window, Some(tab), FullscreenChange::Joined);
        }
        attached
    }

    /// Swaps the placeholder of restored tab `tab`, in whichever window it is, for `content`.
    pub fn replace_placeholder(&mut self, tab: TabId, content: Content) -> bool {
        let Some(window) = self.find_tab(tab) else {
            return false;
        };
        self.workspace_mut(window)
            .is_some_and(|workspace| workspace.replace_placeholder(tab, content))
    }

    /// Counts the live tabs of every window.
    pub fn live_tracker(&self) -> &LiveTracker {
        &self.tracker
    }

    /// Takes the workspace events the session integration acts on (see the module docs).
    pub fn take_events(&mut self) -> Vec<(window::Id, workspace::Event)> {
        self.persist_windows(false);
        std::mem::take(&mut self.events)
    }

    /// The mode a switch is waiting to be confirmed for.
    pub fn pending_switch(&self) -> Option<WindowMode> {
        self.pending_switch
    }

    /// What a close of the main window waits on the user for.
    pub fn pending_exit(&self) -> Option<PendingExit> {
        self.pending_exit
    }

    pub fn is_shutting_down(&self) -> bool {
        self.shutting_down
    }

    // ---- Sessions ----

    /// Sends the sessions opened from now on to the focused tile of workspace window `window`
    /// (a tile's connect prompt asked for them there) until `None` is set; a window that is
    /// gone leaves the mode's own placement.
    pub fn set_open_target(&mut self, window: Option<window::Id>) {
        self.open_target = window;
    }

    /// Opens a session in the open target's window, else where the mode wants it (see the
    /// module docs).
    pub fn open_session(
        &mut self,
        title: impl Into<String>,
        session: Option<String>,
        content: Content,
    ) -> (SessionPlacement, Task<Message>) {
        let target = self
            .open_target
            .filter(|window| self.workspace(*window).is_some())
            .or_else(|| self.main_workspace.is_some().then_some(self.main));
        if let Some(window) = target
            && let Some(workspace) = self.workspace_mut(window)
        {
            let tab = workspace.open_content(title, session, content);
            return (SessionPlacement { window, tab }, Task::none());
        }
        let (window, tab, task) =
            self.open_workspace_window(|workspace| workspace.open_content(title, session, content));
        (SessionPlacement { window, tab }, task)
    }

    /// Opens a workspace window and lets `fill` put its first tab in.
    fn open_workspace_window(
        &mut self,
        fill: impl FnOnce(&mut Workspace) -> TabId,
    ) -> (window::Id, TabId, Task<Message>) {
        self.open_window(
            &WindowRequest::sized(WORKSPACE_WINDOW_SIZE, WORKSPACE_WINDOW_MIN_SIZE)
                .asking_before_close(),
            fill,
        )
    }

    fn open_window(
        &mut self,
        request: &WindowRequest,
        fill: impl FnOnce(&mut Workspace) -> TabId,
    ) -> (window::Id, TabId, Task<Message>) {
        let (id, open) = self.registry.open(WindowRole::Workspace, request);
        let workspace = self
            .windows
            .entry(id)
            .or_insert_with(|| Workspace::empty(self.escape_policy.clone(), self.tracker.clone()));
        // A window a prompt's connection opened (Session list) must not take keys under it.
        workspace.set_modal(self.modal);
        let tab = fill(workspace);
        (id, tab, open.discard())
    }

    // ---- Monitor windows (see `monitor_windows`) ----

    /// Opens a borderless full-screen window per monitor of `layout` for tab `owner`, each
    /// showing the framebuffer at the same position of `framebuffers`.
    pub fn open_monitor_windows(
        &mut self,
        owner: TabId,
        layout: &transitus_display::MonitorLayout,
        framebuffers: impl IntoIterator<Item = transitus_display::SharedFramebuffer>,
        placement_scale: f32,
    ) -> (MonitorGroup, Task<Message>) {
        let (group, task) = self.monitors.open(
            &mut self.registry,
            owner,
            layout,
            framebuffers,
            placement_scale,
        );
        (group, task.map(Message::Monitor))
    }

    /// Opens one window per entry of `screens` for tab `owner`: full screen on its monitor, or an
    /// ordinary window without one (see `monitor_windows::ScreenWindow`).
    pub fn open_screen_windows(
        &mut self,
        owner: TabId,
        screens: Vec<monitor_windows::ScreenWindow>,
        placement_scale: f32,
    ) -> (MonitorGroup, Task<Message>) {
        let (group, task) =
            self.monitors
                .open_screens(&mut self.registry, owner, screens, placement_scale);
        (group, task.map(Message::Monitor))
    }

    /// Closes the windows of `group` (reported by [`Self::take_closed_monitor_groups`]).
    pub fn close_monitor_windows(&mut self, group: MonitorGroup) -> Task<Message> {
        self.monitors.close_group(&mut self.registry, group)
    }

    /// Every display of `group`, in layout order.
    pub fn monitor_displays_mut(
        &mut self,
        group: MonitorGroup,
    ) -> Vec<&mut crate::widgets::remote_display::RemoteDisplay> {
        self.monitors.displays_mut(group)
    }

    /// Gives every window of `group` the action bar flag of its tab.
    pub fn set_monitor_action_bar(&mut self, group: MonitorGroup, action_bar: bool) {
        self.monitors.set_action_bar(group, action_bar);
    }

    /// Moves the action bar of every window of `group` to the edge its tab chose.
    pub fn set_monitor_bar_position(&mut self, group: MonitorGroup, position: RdpBarPosition) {
        self.monitors.set_bar_position(group, position);
    }

    /// Monitor window groups that closed since the last call.
    pub fn take_closed_monitor_groups(&mut self) -> Vec<MonitorGroup> {
        self.monitors.take_closed()
    }

    /// The content of monitor window `id`.
    pub fn monitor_window_view(&self, id: window::Id) -> Element<'_, Message> {
        let sends_keys = self
            .monitors
            .describe(id)
            .is_some_and(|(owner, _)| self.tab_sends_keys(owner));
        self.monitors
            .view(id, sends_keys)
            .map_or_else(|| space().into(), |view| view.map(Message::Monitor))
    }

    /// Whether tab `tab`, in whichever window it is, takes key chords now.
    fn tab_sends_keys(&self, tab: TabId) -> bool {
        self.find_tab(tab)
            .and_then(|window| self.workspace(window))
            .is_some_and(|workspace| {
                workspace
                    .tabs()
                    .any(|candidate| candidate.id() == tab && candidate.sends_keys())
            })
    }

    // ---- Windows whose state the app keeps (session properties) ----

    /// Opens a window of `role` whose content and state live outside the modes (the app draws
    /// it); the caller drops its state when it closes the window with [`Self::close_window`].
    pub fn open_aux_window(
        &mut self,
        role: WindowRole,
        request: &WindowRequest,
    ) -> (window::Id, Task<Message>) {
        let (id, open) = self.registry.open(role, request);
        (id, open.discard())
    }

    /// Reads the window geometry saved in `config_dir` and saves there from now on; a notice
    /// for the user when the saved file could not be used. The app does this before the main
    /// window opens (see [`Self::with_title_bar`]).
    #[cfg(test)]
    pub fn load_window_states(&mut self, config_dir: &Path) -> Option<String> {
        self.children.load(config_dir)
    }

    /// Sets the dialog window kinds that are not remembered (see
    /// [`ChildWindows::set_remembered`]); it applies to the next window opened and to the close
    /// of the open ones.
    pub fn set_window_memory(&mut self, not_remembered: &BTreeSet<String>) {
        self.children.set_remembered(not_remembered);
    }

    /// How a dialog window of `kind` would open now: at the place last used for its kind, else
    /// over the main window (see `child_window`).
    pub fn child_request(&self, kind: ChildKind) -> WindowRequest {
        self.child_request_on(kind, monitors::local_monitors)
    }

    fn child_request_on(
        &self,
        kind: ChildKind,
        monitors: impl FnOnce() -> Vec<Monitor>,
    ) -> WindowRequest {
        let occupied: Vec<Point> = if kind.allows_several() {
            self.registry
                .ids_with_role(kind.role())
                .filter_map(|id| self.registry.geometry(id)?.position)
                .collect()
        } else {
            Vec::new()
        };
        self.children.request(
            kind,
            &Surroundings {
                main: self.registry.geometry(self.main),
                monitor: self.registry.monitor_size(self.main),
                monitors: &monitors(),
                occupied: &occupied,
            },
        )
    }

    /// Opens a dialog window of `kind` (see [`Self::child_request`] and
    /// [`Self::open_aux_window`]).
    pub fn open_child(&mut self, kind: ChildKind) -> (window::Id, Task<Message>) {
        let request = self.child_request(kind);
        self.open_aux_window(kind.role(), &request)
    }

    /// Opens a dialog window of `kind` like [`Self::open_child`], and gives focus back to the
    /// window that had it once the new one has taken it (see
    /// [`WindowRegistry::open_returning_focus`]).
    pub fn open_child_returning_focus(&mut self, kind: ChildKind) -> (window::Id, Task<Message>) {
        let request = self.child_request(kind);
        let (id, open) = self.registry.open_returning_focus(kind.role(), &request);
        (id, open.discard())
    }

    /// Asks the OS to close window `id`; nothing for an unknown or closing window.
    pub fn close_window(&mut self, id: window::Id) -> Task<Message> {
        self.registry.close(id)
    }

    /// Asks the OS to focus window `id`.
    pub fn focus_window(&self, id: window::Id) -> Task<Message> {
        self.registry.focus(id)
    }

    // ---- Title bars (see `title_bar`) ----

    /// The title bar the app draws on window `id`; `None` while the OS draws it, or for a
    /// window that has none.
    pub fn title_bar(&self, id: window::Id) -> Option<TitleBar> {
        self.registry
            .draws_title_bar(id)
            .then(|| TitleBar::new(self.registry.is_maximized(id), self.grip.is_armed(id)))
    }

    /// Switches who draws the title bars, for the open windows and the next ones.
    pub fn set_title_bar(&mut self, style: TitleBarStyle) -> Task<Message> {
        self.registry.set_title_bar(style)
    }

    // ---- Exit ----

    /// The main window was asked to close (OS close or its title bar) while `sessions` are
    /// connected or connecting and `unsaved` editor windows hold unsaved changes: closes it when
    /// there are none of either, else waits for [`Message::ConfirmExit`]. [`Self::close_window`]
    /// never asks.
    pub fn request_exit(&mut self, sessions: usize, unsaved: usize) -> Task<Message> {
        if sessions == 0 && unsaved == 0 {
            return self.close_main();
        }
        self.pending_exit = Some(PendingExit { sessions, unsaved });
        Task::none()
    }

    /// Closes the main window, or with [`Self::hold_exit`] on only notes the request for
    /// [`Self::take_exit_requested`].
    fn close_main(&mut self) -> Task<Message> {
        if self.exit_hold {
            self.exit_requested = true;
            return Task::none();
        }
        self.registry.close(self.main)
    }

    /// Makes a confirmed request to close the main window wait for the app (`true`), which
    /// answers it with [`Self::release_exit`]. Off, the window closes at once.
    pub fn hold_exit(&mut self, hold: bool) {
        self.exit_hold = hold;
    }

    /// Whether the main window was asked to close since the last call, after the question about
    /// active sessions and unsaved editors was answered.
    pub fn take_exit_requested(&mut self) -> bool {
        std::mem::take(&mut self.exit_requested)
    }

    /// Closes the main window, which ends the app, and holds no more requests.
    pub fn release_exit(&mut self) -> Task<Message> {
        self.exit_hold = false;
        self.registry.close(self.main)
    }

    // ---- Modes ----

    /// The user picked `mode` in the settings. Saves it and switches, unless that would close
    /// tabs: then it waits for [`Message::ConfirmModeSwitch`] (see the module docs). The task
    /// takes the main window out of full screen when a switch to the session list leaves it
    /// without a display to exit from.
    pub fn request_mode(
        &mut self,
        mode: WindowMode,
        settings: &mut SettingsModel,
    ) -> (ModeDecision, Task<Message>) {
        self.pending_switch = None;
        if mode == self.mode {
            return (ModeDecision::Unchanged, Task::none());
        }
        let tabs = self
            .main_workspace
            .as_ref()
            .map_or(0, |workspace| workspace.tabs().count());
        if tabs > 0 {
            self.pending_switch = Some(mode);
            return (ModeDecision::NeedsConfirmation { tabs }, Task::none());
        }
        self.apply_mode(mode, settings)
    }

    fn apply_mode(
        &mut self,
        mode: WindowMode,
        settings: &mut SettingsModel,
    ) -> (ModeDecision, Task<Message>) {
        if !settings.save_window_mode(mode) {
            tracing::warn!(?mode, "window mode not saved, so not switched");
            return (ModeDecision::Refused, Task::none());
        }
        let mut task = Task::none();
        match mode {
            WindowMode::SessionList => {
                if let Some(workspace) = self.main_workspace.take() {
                    self.retire(self.main, workspace);
                }
                if self.fullscreen.remove(&self.main) {
                    task = window::set_mode(self.main, window::Mode::Windowed);
                }
            }
            WindowMode::Central => {
                if self.main_workspace.is_none() {
                    let mut workspace =
                        Workspace::with_tracker(self.escape_policy.clone(), self.tracker.clone());
                    if let Some(dir) = &self.config_dir {
                        workspace.load_persisted(dir);
                    }
                    workspace.set_modal(self.modal);
                    self.main_workspace = Some(workspace);
                }
            }
        }
        tracing::info!(?mode, "window mode switched");
        self.mode = mode;
        (ModeDecision::Switched, task)
    }

    /// Keyboard focus for the main window's terminals: none while one of its panels has focus.
    pub fn set_panel_focus(&mut self, panel_focused: bool) {
        if let Some(workspace) = &mut self.main_workspace {
            workspace.set_keyboard_focus(!panel_focused);
        }
    }

    /// Keyboard for every workspace, in every window, while a modal dialog is open:
    /// none. A prompt is drawn over one workspace window ([`Self::window_for`]) and the editors
    /// over the main one; either way no terminal or remote display of the app takes keys, IME input or shortcuts
    /// until the last modal closes, and windows opened meanwhile follow. Monitor windows
    /// are not workspaces and draw no dialog, but they too send nothing to the remote desktop
    /// meanwhile and say why in a banner.
    ///
    /// Returns whether this changed anything; then [`Self::take_events`] may hold a remote
    /// display's keyboard release for its session.
    pub fn set_modal(&mut self, modal: bool) -> bool {
        if self.modal == modal {
            return false;
        }
        self.modal = modal;
        if modal {
            self.clear_drop_cues();
        }
        let main = self.main;
        let workspaces = self
            .main_workspace
            .iter_mut()
            .map(|workspace| (main, workspace))
            .chain(
                self.windows
                    .iter_mut()
                    .map(|(id, workspace)| (*id, workspace)),
            );
        for (id, workspace) in workspaces {
            workspace.set_modal(modal);
            self.events
                .extend(workspace.take_events().into_iter().map(|event| (id, event)));
        }
        self.events.extend(
            self.monitors
                .set_modal(modal)
                .into_iter()
                .map(|(window, tab, event)| {
                    (window, workspace::Event::RemoteDisplay { tab, event })
                }),
        );
        true
    }

    /// Gives every tab, in every window, the script run that holds it ([`Workspace::set_tab_holds`]),
    /// and holds back the monitor windows of the held tabs. Returns whether a tab was taken or
    /// let go; then [`Self::take_events`] may hold a remote display's release for its session.
    pub fn set_tab_holds(&mut self, hold: impl Fn(TabId) -> Option<ScriptHold>) -> bool {
        let mut changed = false;
        let mut held = BTreeSet::new();
        let main = self.main;
        let workspaces = self
            .main_workspace
            .iter_mut()
            .map(|workspace| (main, workspace))
            .chain(
                self.windows
                    .iter_mut()
                    .map(|(id, workspace)| (*id, workspace)),
            );
        for (id, workspace) in workspaces {
            if workspace.set_tab_holds(&hold) {
                changed = true;
                self.events
                    .extend(workspace.take_events().into_iter().map(|event| (id, event)));
            }
            held.extend(
                workspace
                    .tabs()
                    .filter(|tab| tab.hold().is_some())
                    .map(Tab::id),
            );
        }
        let released = self.monitors.set_held(held);
        self.events.extend(
            released.into_iter().map(|(window, tab, event)| {
                (window, workspace::Event::RemoteDisplay { tab, event })
            }),
        );
        changed
    }

    /// Window `window` gained or lost focus: every remote display of its workspace, drawn or not,
    /// and its monitor window display follow, because a display only hears its window's focus
    /// events while it is drawn. Their key releases join [`Self::take_events`].
    fn sync_window_active(&mut self, window: window::Id, active: bool) {
        let mut displays = 0;
        if let Some(workspace) = self.workspace_mut(window) {
            displays += workspace.set_window_active(active);
            let events = workspace.take_events();
            self.events
                .extend(events.into_iter().map(|event| (window, event)));
        }
        displays += usize::from(self.monitors.describe(window).is_some());
        if let Some((tab, event)) = self.monitors.set_window_active(window, active) {
            self.events
                .push((window, workspace::Event::RemoteDisplay { tab, event }));
        }
        tracing::debug!(
            ?window,
            active,
            displays,
            "window focus synced to its displays"
        );
    }

    // ---- Update ----

    pub fn update(&mut self, message: Message, settings: &mut SettingsModel) -> Task<Message> {
        if self.shutting_down {
            return Task::none();
        }
        match message {
            Message::Window(message) => {
                let main_unfocused = matches!(
                    &message,
                    windows::Message::Event(id, window::Event::Unfocused) if *id == self.main
                );
                let workspace_unfocused = matches!(
                    &message,
                    windows::Message::Event(id, window::Event::Unfocused) if self.windows.contains_key(id)
                );
                let focus_change = match &message {
                    windows::Message::Event(id, window::Event::Focused) => Some((*id, true)),
                    windows::Message::Event(id, window::Event::Unfocused) => Some((*id, false)),
                    _ => None,
                };
                let update = self.registry.update(message, Message::Window);
                if let Some((id, focused)) = focus_change {
                    self.sync_window_active(id, focused);
                }
                if main_unfocused {
                    self.save_main_geometry();
                }
                if workspace_unfocused || main_unfocused {
                    self.persist_windows(true);
                }
                let teardown = match update.closed {
                    Some(closed) => self.window_closed(closed),
                    None => Task::none(),
                };
                Task::batch([update.task, teardown])
            }
            Message::Workspace(id, message) => self.route_workspace(id, message),
            Message::ConfirmModeSwitch => match self.pending_switch.take() {
                Some(mode) => self.apply_mode(mode, settings).1,
                None => Task::none(),
            },
            Message::CancelModeSwitch => {
                self.pending_switch = None;
                Task::none()
            }
            Message::ConfirmExit => match self.pending_exit.take() {
                Some(_) => self.close_main(),
                None => Task::none(),
            },
            Message::CancelExit => {
                self.pending_exit = None;
                Task::none()
            }
            Message::Monitor(message) => {
                let window = message.window();
                let (event, task) = self.monitors.update(&mut self.registry, message);
                if let Some((tab, event)) = event {
                    self.events
                        .push((window, workspace::Event::RemoteDisplay { tab, event }));
                }
                self.events.extend(
                    self.monitors
                        .take_keyboard_gained()
                        .into_iter()
                        .map(|tab| (window, workspace::Event::KeyboardGained { tab })),
                );
                task.map(Message::Monitor)
            }
            Message::TitleBar(id, message) => match self.grip.update(id, message) {
                Some(Command::Close) => self.registry.close(id),
                Some(command) => command.task(id),
                None => Task::none(),
            },
        }
    }

    fn route_workspace(&mut self, id: window::Id, message: workspace::Message) -> Task<Message> {
        // A file-manager tab's background work finds the tab after it moved to another window.
        let id = match &message {
            workspace::Message::Files(files) => self.window_of_files(files.tab()).unwrap_or(id),
            _ => id,
        };
        let tracks_drag = matches!(
            message,
            workspace::Message::DragMoved(_)
                | workspace::Message::DragCursorLeft(_)
                | workspace::Message::DragCursorEntered
                | workspace::Message::DragReleased
                | workspace::Message::DragCancelled
        );
        let Some(workspace) = self.workspace_mut(id) else {
            // The window closed (or the main workspace went with a mode switch) meanwhile.
            return Task::none();
        };
        let task = workspace
            .update(message)
            .map(move |message| Message::Workspace(id, message));
        let events = workspace.take_events();
        let mut tasks = vec![task];
        for event in events {
            match event {
                workspace::Event::TabDraggedOut { tab, at, .. } => {
                    tasks.push(self.drop_tab(id, tab, at));
                }
                workspace::Event::RemoteDisplay {
                    event: remote_display::Event::ToggleFullscreen,
                    ..
                } => tasks.push(self.toggle_fullscreen(id)),
                event => self.events.push((id, event)),
            }
        }
        // Any message to the source may have ended its drag (a closed tab ends it too).
        if tracks_drag || self.drop_cues.is_some_and(|cues| cues.source == id) {
            self.refresh_drop_cues(id);
        }
        tasks.push(self.close_if_emptied(id));
        Task::batch(tasks)
    }

    /// Closes workspace window `id` once its last tab is gone (the main window stays).
    pub fn close_if_emptied(&mut self, id: window::Id) -> Task<Message> {
        if self
            .windows
            .get(&id)
            .is_some_and(|w| w.tabs().next().is_none() && !w.has_restore_offer())
        {
            self.registry.close(id)
        } else {
            Task::none()
        }
    }

    /// Whether tab `tab` can move to a new window: a secondary window's only tab already lives
    /// alone in one, while the main window may give away its last tab and stays open, empty.
    pub fn can_move_to_new_window(&self, tab: TabId) -> bool {
        self.can_move(tab, MoveTarget::New)
    }

    /// The windows tab `tab` can move into, most recently used first, with their titles: every
    /// other main or workspace window that is not closing.
    pub fn move_targets(&self, tab: TabId) -> Vec<(window::Id, String)> {
        let Some(source) = self.find_tab(tab) else {
            return Vec::new();
        };
        self.registry
            .recent_first()
            .into_iter()
            .filter(|id| self.can_move(tab, MoveTarget::Window(*id)) && *id != source)
            .map(|id| (id, self.title(id)))
            .collect()
    }

    /// The one rule behind the menu and the move, so they cannot disagree.
    fn can_move(&self, tab: TabId, target: MoveTarget) -> bool {
        if self.shutting_down {
            return false;
        }
        let Some(source) = self.find_tab(tab) else {
            return false;
        };
        match target {
            MoveTarget::New => {
                source == self.main
                    || self
                        .workspace(source)
                        .is_some_and(|workspace| workspace.tabs().count() > 1)
            }
            MoveTarget::Window(id) => {
                id != source
                    && self.workspace(id).is_some()
                    && self
                        .registry
                        .info(id)
                        .is_some_and(|info| info.lifecycle != Lifecycle::Closing)
            }
        }
    }

    /// Moves tab `tab` into a new window, keeping its content and id; nothing closes or
    /// reconnects.
    pub fn move_tab_to_new_window(&mut self, tab: TabId) -> Task<Message> {
        self.move_tab(tab, MoveTarget::New)
    }

    /// Moves tab `tab` to `target`, keeping its content and id; nothing reconnects and no tab is
    /// reported closed. A workspace window left without tabs closes; the main window stays
    /// open with its empty tile. Does nothing when [`Self::can_move`] says no.
    pub fn move_tab(&mut self, tab: TabId, target: MoveTarget) -> Task<Message> {
        self.move_tab_at(tab, target, None)
    }

    /// Where tab `tab`, dragged out of window `source` and last seen at `at` (`source`'s
    /// coordinates), would land if released now. Without a known pointer or window position
    /// (Wayland) no other window can be found, so it is always a new window there.
    pub fn drop_spot(&self, source: window::Id, at: Option<Point>) -> DropSpot {
        let Some(at) = at else {
            return DropSpot::Desktop(None);
        };
        if self.registry.contains_point(source, at) {
            return DropSpot::Source;
        }
        let holds_tabs = |role| match role {
            WindowRole::Workspace => true,
            WindowRole::Main => self.main_workspace.is_some(),
            _ => false,
        };
        match self.registry.window_at(source, at, holds_tabs) {
            Some(window) => DropSpot::Window(window),
            None => DropSpot::Desktop(self.registry.desktop_point(source, at)),
        }
    }

    /// A tab dragged out of `source` was released at `at`: it moves into the window under the
    /// pointer, else into a new window opened there. Ignored while a modal dialog is open, like
    /// the tab menu's moves.
    fn drop_tab(&mut self, source: window::Id, tab: TabId, at: Option<Point>) -> Task<Message> {
        if self.modal {
            tracing::debug!("tab drop ignored: a modal dialog is open");
            return Task::none();
        }
        match self.drop_spot(source, at) {
            DropSpot::Source => Task::none(),
            DropSpot::Window(window) => self.move_tab(tab, MoveTarget::Window(window)),
            DropSpot::Desktop(desktop) => self.move_tab_at(tab, MoveTarget::New, desktop),
        }
    }

    /// The cues for the drag in window `source`, with the words the source shows: none while the
    /// pointer is inside its window, or when the release would be ignored or refused.
    fn drop_cues_of(&self, source: window::Id) -> Option<(DropCues, String)> {
        if self.modal || self.shutting_down {
            return None;
        }
        let (tab, outside, at) = self.workspace(source)?.drag_state()?;
        if !outside {
            return None;
        }
        match self.drop_spot(source, at) {
            DropSpot::Source => None,
            DropSpot::Window(target) => self.can_move(tab, MoveTarget::Window(target)).then(|| {
                let cues = DropCues {
                    source,
                    target: Some(target),
                };
                (cues, strings::tab_drop_to_window(&self.title(target)))
            }),
            DropSpot::Desktop(_) => self.can_move(tab, MoveTarget::New).then(|| {
                let cues = DropCues {
                    source,
                    target: None,
                };
                (cues, strings::TAB_DROP_NEW_WINDOW.to_owned())
            }),
        }
    }

    /// Shows where the tab dragged in window `window` would land, clearing the cues of the last
    /// spot. A window without such a drag leaves another window's cues alone.
    fn refresh_drop_cues(&mut self, window: window::Id) {
        let wanted = self.drop_cues_of(window);
        if wanted.is_none() && self.drop_cues.is_some_and(|cues| cues.source != window) {
            return;
        }
        self.clear_drop_cues();
        let Some((cues, label)) = wanted else {
            return;
        };
        if let Some(workspace) = self.workspace_mut(cues.source) {
            workspace.set_outgoing_drop(Some(label));
        }
        if let Some(workspace) = cues.target.and_then(|target| self.workspace_mut(target)) {
            workspace.set_incoming_drop(true);
        }
        self.drop_cues = Some(cues);
    }

    fn clear_drop_cues(&mut self) {
        let Some(cues) = self.drop_cues.take() else {
            return;
        };
        if let Some(workspace) = self.workspace_mut(cues.source) {
            workspace.set_outgoing_drop(None);
        }
        if let Some(workspace) = cues.target.and_then(|target| self.workspace_mut(target)) {
            workspace.set_incoming_drop(false);
        }
    }

    /// [`Self::move_tab`], opening a new window under the pointer at `desktop` (logical desktop
    /// coordinates) when it is known, else where the platform places it.
    fn move_tab_at(
        &mut self,
        tab: TabId,
        target: MoveTarget,
        desktop: Option<Point>,
    ) -> Task<Message> {
        if !self.can_move(tab, target) {
            return Task::none();
        }
        let Some(source) = self.find_tab(tab) else {
            return Task::none();
        };
        let Some(detached) = self
            .workspace_mut(source)
            .and_then(|workspace| workspace.detach_tab(tab))
        else {
            return Task::none();
        };
        let emptied = self
            .workspace(source)
            .is_some_and(|workspace| workspace.tabs().next().is_none());
        let mut tasks = Vec::new();
        let window = match target {
            MoveTarget::New => {
                let (window, _, open) = self.open_window(&moved_tab_request(desktop), |target| {
                    target.attach_tab(detached)
                });
                tasks.push(open);
                window
            }
            MoveTarget::Window(window) => {
                let modal = self.modal;
                if let Some(workspace) = self.workspace_mut(window) {
                    workspace.attach_tab(detached);
                    workspace.set_modal(modal);
                    let events = workspace.take_events();
                    self.events
                        .extend(events.into_iter().map(|event| (window, event)));
                }
                tasks.push(self.registry.focus(window));
                window
            }
        };
        tracing::debug!(?source, ?window, "tab moved to another window");
        let change = if self.fullscreen.contains(&window) {
            FullscreenChange::Entered
        } else {
            FullscreenChange::Left
        };
        if self.fullscreen.contains(&source) != self.fullscreen.contains(&window) {
            tasks.push(self.tell_fullscreen(window, Some(tab), change));
        }
        if emptied && source != self.main {
            tasks.push(self.registry.close(source));
        }
        Task::batch(tasks)
    }

    /// Ctrl+Alt+Enter, or Exit full screen, in a remote display of `window`: flips the window
    /// between windowed and full screen and tells its remote tabs.
    fn toggle_fullscreen(&mut self, window: window::Id) -> Task<Message> {
        let (mode, change) = if self.fullscreen.remove(&window) {
            (window::Mode::Windowed, FullscreenChange::Left)
        } else {
            self.fullscreen.insert(window);
            (window::Mode::Fullscreen, FullscreenChange::Entered)
        };
        tracing::debug!(?window, ?mode, "window full screen toggled");
        Task::batch([
            window::set_mode(window, mode),
            self.tell_fullscreen(window, None, change),
        ])
    }

    /// Tells the remote tabs of `window` (or only `tab`) about `change`, as a chrome message.
    fn tell_fullscreen(
        &mut self,
        window: window::Id,
        tab: Option<TabId>,
        change: FullscreenChange,
    ) -> Task<Message> {
        let Some(workspace) = self.workspace(window) else {
            return Task::none();
        };
        let displays: Vec<u64> = workspace
            .tabs()
            .filter(|shown| tab.is_none_or(|only| shown.id() == only))
            .filter_map(|shown| shown.content().display().map(RemoteDisplay::id))
            .collect();
        let tasks: Vec<_> = displays
            .into_iter()
            .map(|display| {
                let message = workspace::Message::Chrome(ChromeMessage::new(display, change));
                self.route_workspace(window, message)
            })
            .collect();
        Task::batch(tasks)
    }

    /// Whether main or workspace window `window` is full screen.
    pub fn is_fullscreen(&self, window: window::Id) -> bool {
        self.fullscreen.contains(&window)
    }

    fn window_closed(&mut self, closed: ClosedWindow) -> Task<Message> {
        self.fullscreen.remove(&closed.id);
        if self
            .drop_cues
            .is_some_and(|cues| cues.source == closed.id || cues.target == Some(closed.id))
        {
            self.clear_drop_cues();
        }
        match closed.role {
            WindowRole::Main => {
                self.persist_windows(true);
                if let Some(restored) = closed.restored {
                    self.children.remember_main(restored);
                }
                self.children.save();
                self.shutting_down = true;
                self.pending_switch = None;
                self.pending_exit = None;
                if let Some(workspace) = self.main_workspace.take() {
                    self.retire(self.main, workspace);
                }
                for (id, workspace) in std::mem::take(&mut self.windows) {
                    self.retire(id, workspace);
                }
                iced::exit()
            }
            WindowRole::Workspace => {
                if let Some(workspace) = self.windows.remove(&closed.id) {
                    self.retire(closed.id, workspace);
                    self.persist_windows(false);
                }
                Task::none()
            }
            WindowRole::RemoteMonitor => self.monitors.closed(&mut self.registry, closed.id),
            // The app drops the window's state when it asks for the close.
            WindowRole::ImportExport => {
                self.children.remember(&closed);
                Task::none()
            }
            // The app keeps no other state for them (a properties editor is dropped when the
            // app asks for the close); the size and position are kept for the next one.
            WindowRole::SessionProperties
            | WindowRole::Settings
            | WindowRole::Credentials
            | WindowRole::Profiles
            | WindowRole::BulkProperties
            | WindowRole::ThemeEditor
            | WindowRole::FileViewer
            | WindowRole::Update
            | WindowRole::FailureDetail
            | WindowRole::ScriptProperties
            | WindowRole::ScriptRun
            | WindowRole::ScriptBulk
            | WindowRole::SessionWarnings
            | WindowRole::SessionDetails
            | WindowRole::LiveForwards
            | WindowRole::LogFormatHelp
            | WindowRole::Keymaps
            | WindowRole::SendOptions
            | WindowRole::TriggerFailures => {
                self.children.remember(&closed);
                Task::none()
            }
        }
    }

    /// Writes where the main window is, so a crash or a kill does not lose it. Done when the
    /// window loses focus, which also happens whenever a dialog opens over it.
    fn save_main_geometry(&mut self) {
        if let Some(restored) = self.registry.restored_geometry(self.main) {
            self.children.remember_main(restored);
        }
        self.children.save();
    }

    /// Drops a window's workspace, reporting each of its tabs as closed.
    fn retire(&mut self, id: window::Id, mut workspace: Workspace) {
        workspace.shut_down();
        self.events
            .extend(workspace.take_events().into_iter().map(|event| (id, event)));
    }

    // ---- View ----

    /// The main window's workspace, in Central mode.
    pub fn main_workspace_view(&self, theme: TerminalTheme) -> Option<Element<'_, Message>> {
        let main = self.main;
        self.main_workspace.as_ref().map(|workspace| {
            workspace
                .view(theme)
                .map(move |message| Message::Workspace(main, message))
        })
    }

    /// The content of workspace window `id`; empty for a window without one (closing).
    pub fn workspace_window_view(
        &self,
        id: window::Id,
        theme: TerminalTheme,
    ) -> Element<'_, Message> {
        match self.windows.get(&id) {
            Some(workspace) => workspace
                .view(theme)
                .map(move |message| Message::Workspace(id, message)),
            None => space().into(),
        }
    }

    /// The question shown while an exit or a mode switch waits for confirmation.
    pub fn confirmation_view(&self) -> Option<Popup<'_, Message>> {
        if let Some(PendingExit { sessions, unsaved }) = self.pending_exit {
            return Some(Popup::confirm(
                EXIT_POPUP,
                strings::EXIT_CONFIRM_TITLE,
                strings::exit_confirm(sessions, unsaved),
                strings::EXIT_CONFIRM_ACCEPT,
                Message::ConfirmExit,
                Message::CancelExit,
            ));
        }
        self.pending_switch?;
        let tabs = self
            .main_workspace
            .as_ref()
            .map_or(0, |workspace| workspace.tabs().count());
        Some(Popup::confirm(
            MODE_SWITCH_POPUP,
            strings::WINDOW_MODE_SWITCH_TITLE,
            strings::window_mode_switch_confirm(tabs),
            strings::WINDOW_MODE_SWITCH_ACCEPT,
            Message::ConfirmModeSwitch,
            Message::CancelModeSwitch,
        ))
    }

    /// The title of window `id`.
    pub fn title(&self, id: window::Id) -> String {
        match self.registry.role(id) {
            Some(WindowRole::Workspace) => strings::secondary_window_title(
                self.windows
                    .get(&id)
                    .and_then(Workspace::active_tab)
                    .map(Tab::title),
            ),
            Some(WindowRole::RemoteMonitor) => {
                let tab = self.monitors.describe(id);
                let title = tab.and_then(|(tab, _)| {
                    let window = self.find_tab(tab)?;
                    self.workspace(window)?
                        .tabs()
                        .find(|t| t.id() == tab)
                        .map(|t| t.title().to_owned())
                });
                strings::remote_monitor_window_title(title.as_deref(), tab.map_or(0, |d| d.1))
            }
            // The app titles it from the edited session (`SessionEditors::title`).
            Some(WindowRole::SessionProperties) => strings::secondary_window_title(None),
            Some(WindowRole::Settings) => strings::settings_window_title(),
            // The app titles it from the mode it shows (`ImportExportWindow::title`).
            Some(WindowRole::ImportExport) => strings::import_export_title(None),
            Some(WindowRole::Credentials) => strings::credentials_window_title(),
            Some(WindowRole::Profiles) => strings::profiles_window_title(),
            // The app titles it from the selection (`BulkEditors::title`).
            Some(WindowRole::BulkProperties) => strings::secondary_window_title(None),
            Some(WindowRole::ThemeEditor) => strings::theme_editor_title("", true),
            // The app titles it from the viewed file (`Viewers::title`).
            Some(WindowRole::FileViewer) => strings::secondary_window_title(None),
            // The app titles it from the failure it shows (`FailureDetails::title`).
            Some(WindowRole::FailureDetail) => strings::secondary_window_title(None),
            // The app titles them from the script or run they show (`ScriptWindows::title`).
            Some(WindowRole::ScriptProperties | WindowRole::ScriptRun | WindowRole::ScriptBulk) => {
                strings::secondary_window_title(None)
            }
            // The app titles it from the tab it shows (`App::title`).
            Some(
                WindowRole::SessionWarnings | WindowRole::SessionDetails | WindowRole::LiveForwards,
            ) => strings::secondary_window_title(None),
            Some(WindowRole::Update) => strings::update_window_title(),
            Some(WindowRole::LogFormatHelp) => strings::log_format_help_window_title(),
            Some(WindowRole::Keymaps) => strings::keymaps_window_title(),
            Some(WindowRole::SendOptions) => strings::send_options_window_title(),
            Some(WindowRole::TriggerFailures) => strings::trigger_failures_window_title(),
            Some(WindowRole::Main) | None => main_window_title(),
        }
    }

    // ---- Subscription ----

    /// Window lifecycle events, plus each workspace's own subscription scoped to its window.
    pub fn subscription(&self) -> Subscription<Message> {
        let mut parts = vec![WindowRegistry::subscription().map(Message::Window)];
        for (id, workspace) in self.workspaces() {
            parts.push(
                windows::scoped(workspace.subscription(), id)
                    .map(|(id, message)| Message::Workspace(id, message)),
            );
        }
        Subscription::batch(parts)
    }

    // ---- Development ----

    /// With `TRANSITUS_DEV_TERMINAL_DEMO=1` (debug builds), moves the main window's first tab
    /// into a second window at startup, so multi-window rendering can be checked by eye.
    #[cfg(debug_assertions)]
    pub fn dev_demo(&mut self) -> Task<Message> {
        let enabled =
            std::env::var_os("TRANSITUS_DEV_TERMINAL_DEMO").is_some_and(|value| value == "1");
        let Some(workspace) = self.main_workspace.as_ref().filter(|_| enabled) else {
            return Task::none();
        };
        let first = workspace.tabs().next().map(Tab::id);
        match first.filter(|_| workspace.tabs().count() >= 2) {
            Some(tab) => self.move_tab_to_new_window(tab),
            None => Task::none(),
        }
    }
}

/// How a window opened for a moved tab opens: with the pointer at `desktop` over its title bar
/// when that point is known, else where the platform places it.
fn moved_tab_request(desktop: Option<Point>) -> WindowRequest {
    let request = WindowRequest::sized(WORKSPACE_WINDOW_SIZE, WORKSPACE_WINDOW_MIN_SIZE);
    match desktop {
        Some(point) => request.at(point - DROP_GRAB_OFFSET),
        None => request,
    }
}

/// The main window title.
#[cfg(not(feature = "e2e-update-hooks"))]
fn main_window_title() -> String {
    strings::APP_NAME.to_owned()
}

/// The main window title of an e2e hooks build, which says it is a test build.
#[cfg(feature = "e2e-update-hooks")]
fn main_window_title() -> String {
    crate::updates::headless::window_title(strings::APP_NAME)
}

#[cfg(test)]
mod tests {
    use iced::Point;
    use iced::window::Position;
    use transitus_core::settings;
    use transitus_term::security_gate::EscapePolicy;

    use super::*;

    fn policy() -> SharedEscapePolicy {
        SharedEscapePolicy::new(EscapePolicy::default())
    }

    fn placeholder() -> Content {
        Content::Placeholder { kind: "x".into() }
    }

    struct Harness {
        modes: WindowModes,
        settings: SettingsModel,
        dir: tempfile::TempDir,
    }

    impl Harness {
        /// Starts in `mode` with no tabs (whatever the environment asks for) and the main
        /// window reported open.
        fn new(mode: WindowMode) -> Self {
            let dir = tempfile::tempdir().expect("tempdir");
            let mut settings = SettingsModel::load(dir.path());
            assert!(settings.save_window_mode(mode));
            let (mut modes, _open) = WindowModes::new(mode, policy());
            if let Some(workspace) = &mut modes.main_workspace {
                workspace.close_all();
                workspace.take_events();
            }
            let mut harness = Self {
                modes,
                settings,
                dir,
            };
            let main = harness.modes.main_window();
            harness.opened(main);
            harness
        }

        fn send(&mut self, message: Message) {
            let _ = self.modes.update(message, &mut self.settings);
        }

        fn window_event(&mut self, id: window::Id, event: window::Event) {
            self.send(Message::Window(windows::Message::Event(id, event)));
        }

        fn opened(&mut self, id: window::Id) {
            self.window_event(
                id,
                window::Event::Opened {
                    position: None,
                    size: Size::new(800.0, 600.0),
                },
            );
        }

        fn workspace(&mut self, id: window::Id, message: workspace::Message) {
            self.send(Message::Workspace(id, message));
        }

        fn open_session(&mut self, title: &str, session: &str) -> SessionPlacement {
            let (placement, _task) =
                self.modes
                    .open_session(title, Some(session.to_owned()), placeholder());
            if placement.window != self.modes.main_window() {
                self.opened(placement.window);
            }
            placement
        }

        /// Drags tab `tab` of window `window` out of that window, past its left edge, and
        /// releases it.
        fn drag_out(&mut self, window: window::Id, tab: TabId) {
            self.drag_to(window, tab, Point::new(-200.0, 10.0));
        }

        /// Drags tab `tab` of window `window` out of that window and releases it at `at`
        /// (`window`'s coordinates).
        fn drag_to(&mut self, window: window::Id, tab: TabId, at: Point) {
            self.drag_outside(window, tab, at);
            self.workspace(window, workspace::Message::DragReleased);
        }

        /// Drags tab `tab` of window `window` out of that window to `at` without releasing it.
        fn drag_outside(&mut self, window: window::Id, tab: TabId, at: Point) {
            let pane = self
                .modes
                .workspace(window)
                .expect("workspace")
                .focused_pane();
            self.workspace(window, workspace::Message::TabPressed(pane, tab));
            self.workspace(
                window,
                workspace::Message::DragMoved(Point::new(10.0, 10.0)),
            );
            self.workspace(
                window,
                workspace::Message::DragMoved(Point::new(90.0, 10.0)),
            );
            self.workspace(window, workspace::Message::DragCursorLeft(window));
            self.workspace(window, workspace::Message::DragMoved(at));
        }

        /// Reports window `id` at `position` on the desktop, `size` large, on a monitor of
        /// scale 1.
        fn place(&mut self, id: window::Id, position: Point, size: Size) {
            self.send(Message::Window(windows::Message::ScaleFactor(id, 1.0)));
            self.window_event(id, window::Event::Resized(size));
            self.window_event(id, window::Event::Moved(position));
        }

        fn saved_mode(&self) -> WindowMode {
            SettingsModel::load(self.dir.path()).effective().window_mode
        }

        fn closed_sessions(&mut self) -> Vec<Option<String>> {
            self.modes
                .take_events()
                .into_iter()
                .filter_map(|(_, event)| match event {
                    workspace::Event::TabClosed { session, .. } => Some(session),
                    _ => None,
                })
                .collect()
        }
    }

    fn secondary_windows(modes: &WindowModes) -> Vec<window::Id> {
        modes
            .registry()
            .ids_with_role(WindowRole::Workspace)
            .collect()
    }

    fn tab_titles(workspace: &Workspace) -> Vec<&str> {
        workspace.tabs().map(Tab::title).collect()
    }

    // ---- Open target ----

    /// A Central harness whose main workspace holds "a" and whose other workspace window holds
    /// "b".
    fn central_with_other_window() -> (Harness, window::Id, window::Id) {
        let mut h = Harness::new(WindowMode::Central);
        let main = h.modes.main_window();
        h.open_session("a", "s1");
        let moved = h.open_session("b", "s2").tab;
        h.drag_out(main, moved);
        let other = secondary_windows(&h.modes)[0];
        h.opened(other);
        (h, main, other)
    }

    /// [`central_with_other_window`] with the main window at the desktop origin and the other
    /// window 200 px to its right, both 800 by 600.
    fn placed_central_with_other_window() -> (Harness, window::Id, window::Id) {
        let (mut h, main, other) = central_with_other_window();
        h.place(main, Point::ORIGIN, Size::new(800.0, 600.0));
        h.place(other, Point::new(1000.0, 0.0), Size::new(800.0, 600.0));
        (h, main, other)
    }

    /// Over the other window of [`placed_central_with_other_window`], in main's coordinates.
    const OVER_OTHER: Point = Point::new(1100.0, 100.0);
    /// Over the main window of [`placed_central_with_other_window`], in the other's coordinates.
    const OVER_MAIN: Point = Point::new(-900.0, 100.0);

    #[test]
    fn a_session_opens_in_the_target_windows_focused_tile_and_not_the_main_workspace() {
        let (mut h, main, other) = central_with_other_window();

        assert_eq!(h.open_session("untargeted", "s3").window, main);

        h.modes.set_open_target(Some(other));
        let placement = h.open_session("targeted", "s4");

        assert_eq!(placement.window, other);
        let workspace = h.modes.workspace(other).expect("the window");
        assert_eq!(tab_titles(workspace), ["b", "targeted"]);
        assert_eq!(
            tab_titles(h.modes.main_workspace().expect("main")),
            ["a", "untargeted"]
        );
    }

    #[test]
    fn the_target_is_the_only_window_a_session_can_open_in_while_it_is_set() {
        let mut h = Harness::new(WindowMode::SessionList);
        let first = h.open_session("a", "s1").window;
        let windows_before = secondary_windows(&h.modes).len();

        h.modes.set_open_target(Some(first));
        for session in ["s2", "s3"] {
            assert_eq!(h.open_session(session, session).window, first);
        }

        assert_eq!(secondary_windows(&h.modes).len(), windows_before);
        assert_eq!(
            tab_titles(h.modes.workspace(first).expect("window")).len(),
            3
        );
    }

    #[test]
    fn a_target_that_no_longer_exists_leaves_the_modes_placement() {
        let (mut h, main, other) = central_with_other_window();
        h.modes.set_open_target(Some(other));
        h.window_event(other, window::Event::Closed);
        assert!(h.modes.workspace(other).is_none());
        assert_eq!(h.open_session("lost", "s3").window, main, "Central");

        let mut h = Harness::new(WindowMode::SessionList);
        h.modes.set_open_target(Some(window::Id::unique()));
        let placement = h.open_session("lost", "s1");
        assert_ne!(
            placement.window,
            h.modes.main_window(),
            "Session list: a new window"
        );
        assert_eq!(secondary_windows(&h.modes), [placement.window]);
    }

    #[test]
    fn a_cleared_target_does_not_stick_to_the_next_session() {
        let (mut h, main, other) = central_with_other_window();
        h.modes.set_open_target(Some(other));
        assert_eq!(h.open_session("targeted", "s3").window, other);

        h.modes.set_open_target(None);

        assert_eq!(h.open_session("plain", "s4").window, main);
    }

    // ---- Title bars ----

    #[test]
    fn the_app_draws_the_title_bars_of_custom_windows_and_follows_a_switch() {
        let mut h = Harness::new(WindowMode::SessionList);
        let main = h.modes.main_window();
        let other = h.open_session("router", "s1").window;
        let (aux, _) = h.modes.open_aux_window(
            WindowRole::SessionProperties,
            &WindowRequest::sized(WORKSPACE_WINDOW_SIZE, WORKSPACE_WINDOW_MIN_SIZE),
        );
        for id in [main, other, aux] {
            assert!(h.modes.title_bar(id).is_some(), "{id:?}");
        }

        let switched = h.modes.set_title_bar(TitleBarStyle::Native);
        assert_eq!(switched.units(), 3, "each window's decorations flip");
        for id in [main, other, aux] {
            assert!(h.modes.title_bar(id).is_none(), "{id:?}");
        }

        let (native, _) = WindowModes::with_title_bar(
            WindowMode::Central,
            TitleBarStyle::Native,
            policy(),
            ChildWindows::default(),
        );
        assert!(native.title_bar(native.main_window()).is_none());
    }

    #[test]
    fn a_fresh_central_main_workspace_has_no_tabs() {
        let (modes, _) = WindowModes::with_title_bar(
            WindowMode::Central,
            TitleBarStyle::Native,
            policy(),
            ChildWindows::default(),
        );

        let workspace = modes.main_workspace().expect("a central workspace");
        assert_eq!(workspace.tabs().count(), 0);
        assert_eq!(workspace.tile_count(), 1);
    }

    #[test]
    fn the_title_bar_closes_its_window_and_arms_a_drag_per_window() {
        let mut h = Harness::new(WindowMode::SessionList);
        let main = h.modes.main_window();
        let other = h.open_session("router", "s1").window;

        h.send(Message::TitleBar(other, title_bar::Message::Pressed));
        assert!(h.modes.grip.is_armed(other) && !h.modes.grip.is_armed(main));

        h.send(Message::TitleBar(other, title_bar::Message::Close));
        assert_eq!(
            h.modes.registry().info(other).map(|info| info.lifecycle),
            Some(windows::Lifecycle::Closing)
        );
        h.window_event(other, window::Event::Closed);
        assert_eq!(h.closed_sessions(), [Some("s1".to_owned())]);
    }

    // ---- Mode switching ----

    #[test]
    fn switching_to_session_list_and_back_keeps_the_setting_and_one_main_window() {
        let mut h = Harness::new(WindowMode::Central);
        let main = h.modes.main_window();
        h.open_session("router", "s1");

        let decision = h
            .modes
            .request_mode(WindowMode::SessionList, &mut h.settings)
            .0;
        assert_eq!(decision, ModeDecision::NeedsConfirmation { tabs: 1 });
        assert_eq!(h.modes.mode(), WindowMode::Central, "nothing changes yet");
        assert_eq!(h.saved_mode(), WindowMode::Central);

        h.send(Message::ConfirmModeSwitch);
        assert_eq!(h.modes.mode(), WindowMode::SessionList);
        assert_eq!(h.saved_mode(), WindowMode::SessionList);
        assert!(h.modes.main_workspace().is_none());
        assert_eq!(h.closed_sessions(), [Some("s1".to_owned())]);
        assert_eq!(h.modes.live_tracker().live(), 0);
        assert_eq!(h.modes.registry().len(), 1, "no window opened or closed");

        let decision = h.modes.request_mode(WindowMode::Central, &mut h.settings).0;
        assert_eq!(decision, ModeDecision::Switched, "nothing to close");
        assert_eq!(h.modes.mode(), WindowMode::Central);
        assert_eq!(h.saved_mode(), WindowMode::Central);
        assert!(h.modes.main_workspace().is_some());
        assert_eq!(h.modes.registry().len(), 1);
        assert_eq!(h.modes.main_window(), main);

        assert_eq!(
            h.modes.request_mode(WindowMode::Central, &mut h.settings).0,
            ModeDecision::Unchanged
        );
    }

    #[test]
    fn an_empty_main_window_switches_without_asking() {
        let mut h = Harness::new(WindowMode::Central);

        let decision = h
            .modes
            .request_mode(WindowMode::SessionList, &mut h.settings)
            .0;

        assert_eq!(decision, ModeDecision::Switched);
        assert_eq!(h.modes.mode(), WindowMode::SessionList);
    }

    #[test]
    fn cancelling_the_switch_keeps_everything() {
        let mut h = Harness::new(WindowMode::Central);
        h.open_session("router", "s1");
        let _ = h
            .modes
            .request_mode(WindowMode::SessionList, &mut h.settings);
        assert_eq!(h.modes.pending_switch(), Some(WindowMode::SessionList));
        drop(h.modes.confirmation_view().expect("question shown"));

        h.send(Message::CancelModeSwitch);

        assert_eq!(h.modes.pending_switch(), None);
        assert!(h.modes.confirmation_view().is_none());
        assert_eq!(h.modes.mode(), WindowMode::Central);
        assert_eq!(h.saved_mode(), WindowMode::Central);
        assert_eq!(h.modes.live_tracker().live(), 1);
        h.send(Message::ConfirmModeSwitch);
        assert_eq!(
            h.modes.mode(),
            WindowMode::Central,
            "a stale confirm does nothing"
        );
    }

    // ---- Closing the application ----

    fn main_lifecycle(h: &Harness) -> Option<windows::Lifecycle> {
        h.modes
            .registry()
            .info(h.modes.main_window())
            .map(|info| info.lifecycle)
    }

    #[test]
    fn the_main_window_reports_a_close_request_instead_of_closing() {
        let request = WindowModes::main_request(&ChildWindows::default(), Vec::new);
        assert!(!request.settings().exit_on_close_request);
    }

    #[test]
    fn a_held_exit_leaves_the_window_open_until_the_app_releases_it() {
        let mut h = Harness::new(WindowMode::Central);
        h.modes.hold_exit(true);

        let task = h.modes.request_exit(0, 0);

        assert_eq!(task.units(), 0, "nothing closes while the exit is held");
        assert_eq!(main_lifecycle(&h), Some(windows::Lifecycle::Open));
        assert!(h.modes.take_exit_requested());
        assert!(!h.modes.take_exit_requested(), "one request, noted once");

        let released = h.modes.release_exit();

        assert_eq!(released.units(), 1);
        assert_eq!(main_lifecycle(&h), Some(windows::Lifecycle::Closing));
    }

    #[test]
    fn a_held_exit_after_the_question_waits_for_the_app_too() {
        let mut h = Harness::new(WindowMode::Central);
        h.modes.hold_exit(true);
        let _ = h.modes.request_exit(2, 0);

        h.send(Message::ConfirmExit);

        assert_eq!(h.modes.pending_exit(), None);
        assert_eq!(main_lifecycle(&h), Some(windows::Lifecycle::Open));
        assert!(h.modes.take_exit_requested());
    }

    #[test]
    fn closing_the_main_window_without_active_sessions_closes_it_at_once() {
        let mut h = Harness::new(WindowMode::Central);

        let task = h.modes.request_exit(0, 0);

        assert_eq!(task.units(), 1);
        assert_eq!(h.modes.pending_exit(), None);
        assert!(h.modes.confirmation_view().is_none());
        assert_eq!(main_lifecycle(&h), Some(windows::Lifecycle::Closing));
    }

    #[test]
    fn closing_the_main_window_with_active_sessions_asks_and_cancel_keeps_the_app_open() {
        let mut h = Harness::new(WindowMode::Central);

        let task = h.modes.request_exit(2, 0);

        assert_eq!(task.units(), 0, "nothing closes yet");
        assert_eq!(
            h.modes.pending_exit(),
            Some(PendingExit {
                sessions: 2,
                unsaved: 0
            })
        );
        assert_eq!(main_lifecycle(&h), Some(windows::Lifecycle::Open));
        drop(h.modes.confirmation_view().expect("question shown"));

        h.send(Message::CancelExit);

        assert_eq!(h.modes.pending_exit(), None);
        assert!(h.modes.confirmation_view().is_none());
        assert_eq!(main_lifecycle(&h), Some(windows::Lifecycle::Open));
        assert!(!h.modes.is_shutting_down());
        let stale = h.modes.update(Message::ConfirmExit, &mut h.settings);
        assert_eq!(stale.units(), 0, "a stale confirm does nothing");
        assert_eq!(main_lifecycle(&h), Some(windows::Lifecycle::Open));
    }

    #[test]
    fn accepting_the_exit_question_closes_the_main_window() {
        let mut h = Harness::new(WindowMode::Central);
        let _ = h.modes.request_exit(1, 0);

        let task = h.modes.update(Message::ConfirmExit, &mut h.settings);

        assert_eq!(task.units(), 1);
        assert_eq!(h.modes.pending_exit(), None);
        assert_eq!(main_lifecycle(&h), Some(windows::Lifecycle::Closing));
        h.window_event(h.modes.main_window(), window::Event::Closed);
        assert!(h.modes.is_shutting_down());
    }

    #[test]
    fn unsaved_editor_windows_alone_make_the_main_window_ask() {
        use iced::advanced::widget::{Id, Operation};

        use crate::panels::focus_probe::Probe;

        struct Texts(Vec<String>);

        impl Operation for Texts {
            fn text(&mut self, _: Option<&Id>, _: iced::Rectangle, text: &str) {
                self.0.push(text.to_owned());
            }

            fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
                operate(self);
            }
        }

        let mut h = Harness::new(WindowMode::Central);

        let task = h.modes.request_exit(0, 2);

        assert_eq!(task.units(), 0, "nothing closes yet");
        assert_eq!(
            h.modes.pending_exit(),
            Some(PendingExit {
                sessions: 0,
                unsaved: 2
            })
        );
        assert_eq!(main_lifecycle(&h), Some(windows::Lifecycle::Open));
        let mut shown = Texts(Vec::new());
        Probe::new(h.modes.confirmation_view().expect("question shown").view()).operate(&mut shown);
        assert!(
            shown.0.contains(&strings::exit_confirm(0, 2)),
            "the question names the unsaved windows: {:?}",
            shown.0
        );

        h.send(Message::CancelExit);
        assert_eq!(h.modes.pending_exit(), None);
        assert_eq!(main_lifecycle(&h), Some(windows::Lifecycle::Open));

        let _ = h.modes.request_exit(0, 1);
        let task = h.modes.update(Message::ConfirmExit, &mut h.settings);
        assert_eq!(task.units(), 1);
        assert_eq!(main_lifecycle(&h), Some(windows::Lifecycle::Closing));
    }

    #[test]
    fn closing_a_window_directly_never_asks() {
        let mut h = Harness::new(WindowMode::Central);
        let main = h.modes.main_window();

        let task = h.modes.close_window(main);

        assert_eq!(task.units(), 1);
        assert_eq!(h.modes.pending_exit(), None);
        h.window_event(main, window::Event::Closed);
        assert!(h.modes.is_shutting_down());
    }

    #[test]
    fn the_exit_question_names_the_sessions_and_both_answers_use_the_keyboard() {
        use iced::keyboard::key::Named;

        use crate::panels::focus_probe::{Probe, named};

        assert_eq!(
            strings::exit_confirm(1, 0),
            "1 session is still active. Closing Transitus disconnects it."
        );
        assert_eq!(
            strings::exit_confirm(3, 0),
            "3 sessions are still active. Closing Transitus disconnects them."
        );

        let mut h = Harness::new(WindowMode::Central);
        let _ = h.modes.request_exit(3, 0);
        let view = || h.modes.confirmation_view().expect("question shown").view();
        let mut probe = Probe::new(view());
        assert_eq!(probe.apply(focus_exit_question::<Message>()), 1);
        assert_eq!(
            probe.focused(),
            Some(named(popup::focus_id(EXIT_POPUP))),
            "Cancel, not the destructive answer"
        );
        assert_eq!(probe.focused_position(), Some(0), "Cancel comes first");

        let mut probe = Probe::new(view());
        let pressed: Vec<String> = probe
            .activate_each(Named::Enter)
            .into_iter()
            .map(|messages| format!("{messages:?}"))
            .collect();
        assert_eq!(pressed, ["[CancelExit]", "[ConfirmExit]"]);
    }

    /// The mode-switch question is a decision that closes tabs: it takes keyboard focus when it
    /// appears, on the safe answer, and both answers work from the keyboard.
    #[test]
    fn the_mode_switch_question_takes_focus_on_cancel_and_both_answers_use_the_keyboard() {
        use iced::keyboard::key::Named;

        use crate::panels::focus_probe::{Probe, named};

        let mut h = Harness::new(WindowMode::Central);
        h.open_session("router", "s1");
        let decision = h
            .modes
            .request_mode(WindowMode::SessionList, &mut h.settings)
            .0;
        assert_eq!(decision, ModeDecision::NeedsConfirmation { tabs: 1 });

        let view = || h.modes.confirmation_view().expect("question shown").view();
        let mut probe = Probe::new(view());
        assert_eq!(probe.focused(), None, "nothing is focused before the task");
        assert_eq!(probe.apply(focus_question::<Message>()), 1);
        assert_eq!(
            probe.focused(),
            Some(named(popup::focus_id(MODE_SWITCH_POPUP))),
            "Cancel, not the destructive answer"
        );
        assert_eq!(probe.focused_position(), Some(0), "Cancel comes first");

        for key in [Named::Enter, Named::Space] {
            let mut probe = Probe::new(view());
            let pressed: Vec<String> = probe
                .activate_each(key)
                .into_iter()
                .map(|messages| format!("{messages:?}"))
                .collect();
            assert_eq!(
                pressed,
                ["[CancelModeSwitch]", "[ConfirmModeSwitch]"],
                "{key:?}"
            );
        }
    }

    #[test]
    fn a_switch_that_cannot_be_saved_does_not_happen() {
        let mut h = Harness::new(WindowMode::Central);
        let dir = tempfile::tempdir().expect("tempdir");
        let (effective, _, _) = settings::load_effective(dir.path()).expect("defaults");
        h.settings = SettingsModel::from_resolved(
            dir.path().to_owned(),
            effective,
            settings::LockedFields {
                window_mode: true,
                ..settings::LockedFields::default()
            },
            Vec::new(),
        );

        let decision = h
            .modes
            .request_mode(WindowMode::SessionList, &mut h.settings)
            .0;

        assert_eq!(decision, ModeDecision::Refused);
        assert_eq!(h.modes.mode(), WindowMode::Central);
    }

    #[test]
    fn switching_modes_leaves_other_windows_alone() {
        let mut h = Harness::new(WindowMode::Central);
        let main = h.modes.main_window();
        h.open_session("a", "s1");
        let moved = h.open_session("b", "s2").tab;
        h.drag_out(main, moved);
        let other = secondary_windows(&h.modes)[0];
        h.opened(other);

        let _ = h
            .modes
            .request_mode(WindowMode::SessionList, &mut h.settings);
        h.send(Message::ConfirmModeSwitch);
        assert_eq!(h.closed_sessions(), [Some("s1".to_owned())]);
        let _ = h.modes.request_mode(WindowMode::Central, &mut h.settings);

        assert_eq!(secondary_windows(&h.modes), [other]);
        assert_eq!(h.modes.find_tab(moved), Some(other));
        let fresh_main_tabs = h.modes.main_workspace().map_or(0, |w| w.tabs().count());
        assert_eq!(h.modes.live_tracker().live(), 1 + fresh_main_tabs);
    }

    #[test]
    fn the_saved_central_layout_survives_a_round_trip_through_session_list() {
        let mut h = Harness::new(WindowMode::Central);
        let config = h.dir.path().to_owned();
        h.modes.load_persisted(&config);
        h.open_session("a", "s1");
        h.open_session("b", "s2");

        let _ = h
            .modes
            .request_mode(WindowMode::SessionList, &mut h.settings);
        h.send(Message::ConfirmModeSwitch);
        let _ = h.modes.request_mode(WindowMode::Central, &mut h.settings);
        let main = h.modes.main_window();
        h.workspace(main, workspace::Message::RestoreAccepted);

        let workspace = h.modes.main_workspace().expect("central");
        let sessions: Vec<Option<&str>> = workspace.tabs().map(Tab::session).collect();
        assert_eq!(sessions, [Some("s1"), Some("s2")]);
    }

    // ---- Central mode: dragging tabs out ----

    #[test]
    fn a_tab_dragged_out_opens_a_new_window_holding_that_tab() {
        let mut h = Harness::new(WindowMode::Central);
        let main = h.modes.main_window();
        h.open_session("router", "s1");
        let moved = h.open_session("switch", "s2").tab;
        assert_eq!(h.modes.registry().len(), 1);

        h.drag_out(main, moved);

        assert_eq!(h.modes.registry().len(), 2);
        let windows = secondary_windows(&h.modes);
        assert_eq!(windows.len(), 1);
        let new = windows[0];
        let target = h.modes.workspace(new).expect("new window workspace");
        assert_eq!(tab_titles(target), ["switch"]);
        assert_eq!(
            target.tabs().next().map(Tab::id),
            Some(moved),
            "same tab, same id"
        );
        assert_eq!(target.tabs().next().and_then(Tab::session), Some("s2"));
        let main_workspace = h.modes.main_workspace().expect("central");
        assert_eq!(tab_titles(main_workspace), ["router"]);
        assert_eq!(h.modes.find_tab(moved), Some(new));
        assert_eq!(h.modes.live_tracker().live(), 2, "moving closes nothing");
        assert!(h.closed_sessions().is_empty());
        assert_eq!(
            h.modes.title(new),
            strings::secondary_window_title(Some("switch"))
        );
    }

    #[test]
    fn a_title_rule_follows_its_tab_to_another_window() {
        use transitus_core::tab_title::{TabTitle, TabTitleMode, TitleContext};

        let mut h = Harness::new(WindowMode::Central);
        let main = h.modes.main_window();
        h.open_session("router", "s1");
        let moved = h.open_session("switch", "s2").tab;
        let host = TabTitle {
            mode: TabTitleMode::Host,
            template: String::new(),
        };
        let context = TitleContext {
            session: "switch".to_owned(),
            ..TitleContext::default()
        };
        h.modes
            .set_tab_title_rule(moved, TitleRule::new(&host, &TabTitle::default(), context));
        let ghost = TabId::test(u64::MAX);
        h.modes.set_tab_title_rule(
            ghost,
            TitleRule::new(&host, &TabTitle::default(), TitleContext::default()),
        );

        h.drag_out(main, moved);
        let new = h.modes.find_tab(moved).expect("the tab is in a new window");
        assert_ne!(new, main);
        let workspace = h.modes.workspace_mut(new).expect("workspace");
        workspace.set_tab_host_title(moved, Some("admin@switch:~".to_owned()));

        let tab = workspace.tabs().find(|tab| tab.id() == moved).expect("tab");
        assert_eq!(tab.label_parts().main, "admin@switch:~");
        assert_eq!(tab.title(), "switch");
        assert_eq!(
            h.modes.title(new),
            strings::secondary_window_title(Some("switch")),
            "the window title keeps the session name"
        );
    }

    #[test]
    fn a_held_terminal_stays_locked_in_the_window_it_moves_to_until_let_go() {
        let mut h = Harness::new(WindowMode::Central);
        let main = h.modes.main_window();
        let workspace = h.modes.main_workspace.as_mut().expect("central");
        workspace.open_content("a", None, placeholder());
        let tab = workspace.open_terminal("t", None, Terminal::interim(policy()));
        let hold = |id: TabId| {
            (id == tab).then(|| ScriptHold {
                run: 1,
                script: "deploy.lua".to_owned(),
                fraction: None,
                message: None,
                elapsed: std::time::Duration::ZERO,
                frame: 0,
                still: false,
                cancelling: false,
            })
        };
        let locked = |h: &mut Harness| h.modes.terminal_mut(tab).expect("terminal").input_locked();

        assert!(h.modes.set_tab_holds(hold));
        assert!(!h.modes.set_tab_holds(hold), "nothing changed");
        h.drag_out(main, tab);
        let window = h.modes.find_tab(tab).expect("moved");
        assert_ne!(window, main);
        h.opened(window);
        assert!(locked(&mut h), "the lock moved with the tab");
        assert!(!h.modes.set_tab_holds(hold), "and so did the hold");

        assert!(h.modes.set_tab_holds(|_| None));
        assert!(!locked(&mut h));
    }

    #[test]
    fn a_tab_moved_twice_keeps_its_terminal() {
        let mut h = Harness::new(WindowMode::Central);
        let main = h.modes.main_window();
        let terminal = Terminal::interim(policy());
        let terminal_id = terminal.id();
        let workspace = h.modes.main_workspace.as_mut().expect("central");
        workspace.open_content("a", None, placeholder());
        let tab = workspace.open_terminal("t", None, terminal);
        workspace.open_content("b", None, placeholder());

        h.drag_out(main, tab);
        let first = h.modes.find_tab(tab).expect("moved");
        h.opened(first);
        h.modes
            .workspace_mut(first)
            .expect("window")
            .open_content("c", None, placeholder());
        h.drag_out(first, tab);
        let second = h.modes.find_tab(tab).expect("moved again");

        assert_ne!(second, first);
        assert_eq!(h.modes.registry().len(), 3);
        assert_eq!(h.modes.terminal_mut(tab).map(|t| t.id()), Some(terminal_id));
    }

    #[test]
    fn dragging_out_the_only_tab_of_a_secondary_window_changes_nothing() {
        let mut h = Harness::new(WindowMode::Central);
        let main = h.modes.main_window();
        h.open_session("a", "s1");
        let tab = h.open_session("b", "s2").tab;
        h.drag_out(main, tab);
        let window = h.modes.find_tab(tab).expect("moved");
        h.opened(window);

        h.drag_out(window, tab);

        assert_eq!(h.modes.find_tab(tab), Some(window));
        assert_eq!(h.modes.registry().len(), 2);
    }

    #[test]
    fn the_main_window_can_give_away_its_last_tab() {
        let mut h = Harness::new(WindowMode::Central);
        let main = h.modes.main_window();
        let tab = h.open_session("only", "s1").tab;

        h.drag_out(main, tab);

        assert_eq!(h.modes.main_workspace().map(|w| w.tabs().count()), Some(0));
        assert_eq!(h.modes.registry().len(), 2, "the main window stays");
    }

    #[test]
    fn a_menu_move_gives_the_same_tab_a_new_window_and_closes_nothing() {
        let mut h = Harness::new(WindowMode::Central);
        let main = h.modes.main_window();
        h.open_session("router", "s1");
        let moved = h.open_session("switch", "s2").tab;
        h.modes.take_events();

        assert!(h.modes.can_move_to_new_window(moved));
        let _ = h.modes.move_tab_to_new_window(moved);

        let new = h.modes.find_tab(moved).expect("the tab is somewhere");
        assert_ne!(new, main);
        assert!(!h.modes.workspace(main).expect("main").contains_tab(moved));
        assert_eq!(h.modes.live_tracker().live(), 2);
        assert!(h.closed_sessions().is_empty());
        assert!(!h.modes.can_move_to_new_window(moved), "alone there now");
    }

    #[test]
    fn the_only_tab_of_a_secondary_window_cannot_move_to_a_new_window() {
        let mut h = Harness::new(WindowMode::Central);
        let main = h.modes.main_window();
        h.open_session("a", "s1");
        let tab = h.open_session("b", "s2").tab;
        h.drag_out(main, tab);
        let window = h.modes.find_tab(tab).expect("moved");
        h.opened(window);

        assert!(!h.modes.can_move_to_new_window(tab));
        let _ = h.modes.move_tab_to_new_window(tab);

        assert_eq!(h.modes.find_tab(tab), Some(window));
        assert_eq!(h.modes.registry().len(), 2);
    }

    #[test]
    fn the_last_tab_of_the_main_window_moves_and_main_stays_open_with_an_empty_tile() {
        let mut h = Harness::new(WindowMode::Central);
        let main = h.modes.main_window();
        let tab = h.open_session("only", "s1").tab;

        assert!(h.modes.can_move_to_new_window(tab));
        let _ = h.modes.move_tab_to_new_window(tab);

        let new = h.modes.find_tab(tab).expect("moved");
        assert_ne!(new, main);
        let workspace = h
            .modes
            .main_workspace()
            .expect("main still has a workspace");
        assert_eq!(workspace.tabs().count(), 0);
        assert_eq!(workspace.tile_count(), 1);
        assert!(h.modes.registry().contains(main));
        assert_eq!(h.modes.registry().len(), 2);
    }

    #[test]
    fn a_prompt_owned_by_a_moved_tab_is_drawn_by_its_new_window() {
        let mut h = Harness::new(WindowMode::Central);
        let main = h.modes.main_window();
        h.open_session("a", "s1");
        let tab = h.open_session("b", "s2").tab;
        assert_eq!(h.modes.window_for(DialogOwner::Tab(tab)), main);

        let _ = h.modes.move_tab_to_new_window(tab);

        let new = h.modes.find_tab(tab).expect("moved");
        assert_eq!(h.modes.window_for(DialogOwner::Tab(tab)), new);
        assert_ne!(new, main);
    }

    // ---- Moving a tab to an existing window ----

    #[test]
    fn a_tab_moves_between_windows_with_its_id_and_nothing_closes() {
        let (mut h, main, other) = central_with_other_window();
        let moved = h.open_session("c", "s3").tab;
        assert_eq!(h.modes.find_tab(moved), Some(main));
        h.modes.take_events();
        let live = h.modes.live_tracker().live();

        let _ = h.modes.move_tab(moved, MoveTarget::Window(other));

        assert_eq!(h.modes.find_tab(moved), Some(other));
        assert_eq!(h.modes.live_tracker().live(), live);
        assert!(h.closed_sessions().is_empty());
        assert_eq!(h.modes.registry().len(), 2, "no window opened");
        assert_eq!(
            tab_titles(h.modes.workspace(other).expect("other")),
            ["b", "c"]
        );
    }

    #[test]
    fn the_emptied_secondary_window_closes_and_the_session_stays_live() {
        let (mut h, main, other) = central_with_other_window();
        let moved = h
            .modes
            .workspace(other)
            .and_then(|workspace| workspace.tabs().next())
            .map(Tab::id)
            .expect("tab");
        h.modes.take_events();
        let live = h.modes.live_tracker().live();

        let _ = h.modes.move_tab(moved, MoveTarget::Window(main));
        assert_eq!(
            h.modes.registry().info(other).map(|i| i.lifecycle),
            Some(Lifecycle::Closing)
        );
        h.window_event(other, window::Event::Closed);

        assert!(!h.modes.registry().contains(other), "no empty window stays");
        assert_eq!(h.modes.find_tab(moved), Some(main));
        assert_eq!(h.modes.live_tracker().live(), live);
        assert!(h.closed_sessions().is_empty());
    }

    #[test]
    fn the_main_window_keeps_an_empty_tile_when_its_last_tab_moves_to_another_window() {
        let (mut h, main, other) = central_with_other_window();
        let moved = h
            .modes
            .main_workspace()
            .and_then(Workspace::active_tab)
            .map(Tab::id)
            .expect("tab");

        let _ = h.modes.move_tab(moved, MoveTarget::Window(other));

        assert_eq!(
            h.modes.registry().info(main).map(|i| i.lifecycle),
            Some(Lifecycle::Open)
        );
        let workspace = h.modes.main_workspace().expect("main workspace");
        assert_eq!(workspace.tabs().count(), 0);
        assert_eq!(workspace.tile_count(), 1);
        assert_eq!(h.modes.find_tab(moved), Some(other));
    }

    #[test]
    fn moving_the_only_tab_of_one_secondary_window_into_another_closes_the_first() {
        let (mut h, main, first) = central_with_other_window();
        let tab = h.open_session("c", "s3").tab;
        h.drag_out(main, tab);
        let second = h.modes.find_tab(tab).expect("moved");
        h.opened(second);
        assert_ne!(first, second);

        let _ = h.modes.move_tab(tab, MoveTarget::Window(first));
        h.window_event(second, window::Event::Closed);

        assert!(!h.modes.registry().contains(second));
        assert_eq!(h.modes.find_tab(tab), Some(first));
        assert_eq!(secondary_windows(&h.modes), [first]);
    }

    #[test]
    fn session_list_mode_offers_the_session_windows_but_never_the_main_window() {
        let mut h = Harness::new(WindowMode::SessionList);
        let main = h.modes.main_window();
        let a = h.open_session("a", "s1");
        let b = h.open_session("b", "s2");

        let targets = h.modes.move_targets(a.tab);

        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].0, b.window);
        assert_eq!(targets[0].1, h.modes.title(b.window));
        let _ = h.modes.move_tab(a.tab, MoveTarget::Window(main));
        assert_eq!(h.modes.find_tab(a.tab), Some(a.window), "main is no target");
    }

    #[test]
    fn move_targets_list_other_windows_most_recently_used_first() {
        let (mut h, main, first) = central_with_other_window();
        let tab = h.open_session("c", "s3").tab;
        h.drag_out(main, tab);
        let second = h.modes.find_tab(tab).expect("moved");
        h.opened(second);
        let keep = h.open_session("d", "s4").tab;
        let targets = |h: &Harness| -> Vec<window::Id> {
            h.modes
                .move_targets(keep)
                .into_iter()
                .map(|target| target.0)
                .collect()
        };

        h.window_event(first, window::Event::Focused);
        assert_eq!(targets(&h), [first, second]);

        h.window_event(second, window::Event::Focused);
        assert_eq!(targets(&h), [second, first]);
    }

    #[test]
    fn moving_into_a_full_screen_window_folds_the_remote_bar_and_moving_out_restores_it() {
        use FullscreenChange::{Entered, Left};

        let (mut h, main, other) = central_with_other_window();
        let display = RemoteDisplay::blank();
        let (placement, _) =
            h.modes
                .open_session("desk", None, Content::RemoteDisplay(Box::new(display)));
        let log = std::sync::Arc::default();
        assert!(
            h.modes
                .attach_chrome(placement.tab, Box::new(Heard(std::sync::Arc::clone(&log))))
        );
        assert_eq!(placement.window, main);
        h.modes.fullscreen.insert(other);
        let heard = || -> Vec<FullscreenChange> { log.lock().expect("heard").clone() };
        assert!(heard().is_empty());

        let _ = h.modes.move_tab(placement.tab, MoveTarget::Window(other));
        assert_eq!(heard(), [Entered]);

        let _ = h.modes.move_tab(placement.tab, MoveTarget::Window(main));
        assert_eq!(heard(), [Entered, Left]);
    }

    #[test]
    fn the_arriving_tab_takes_no_keyboard_while_a_modal_is_open() {
        let (mut h, _main, other) = central_with_other_window();
        let moved = h.open_session("c", "s3").tab;
        h.modes.set_modal(true);

        let _ = h.modes.move_tab(moved, MoveTarget::Window(other));

        assert_eq!(h.modes.find_tab(moved), Some(other));
        assert_eq!(
            h.modes.workspace(other).map(Workspace::has_keyboard_focus),
            Some(false)
        );
        h.modes.set_modal(false);
        assert_eq!(
            h.modes.workspace(other).map(Workspace::has_keyboard_focus),
            Some(true)
        );
    }

    #[test]
    fn an_invalid_target_changes_nothing() {
        let (mut h, main, other) = central_with_other_window();
        let moved = h.open_session("c", "s3").tab;
        let windows = h.modes.registry().len();

        for target in [
            MoveTarget::Window(window::Id::unique()),
            MoveTarget::Window(main),
        ] {
            let _ = h.modes.move_tab(moved, target);
            assert_eq!(h.modes.find_tab(moved), Some(main));
            assert_eq!(h.modes.registry().len(), windows);
        }

        let _ = h.modes.close_window(other);
        let _ = h.modes.move_tab(moved, MoveTarget::Window(other));
        assert_eq!(h.modes.find_tab(moved), Some(main), "a closing window");
        assert!(h.modes.move_targets(moved).is_empty());
    }

    // ---- Dropping a dragged tab onto a window ----

    #[test]
    fn a_tab_dropped_over_another_window_moves_there_and_opens_no_window() {
        let (mut h, main, other) = placed_central_with_other_window();
        let moved = h.open_session("c", "s3").tab;
        h.modes.take_events();

        h.drag_to(main, moved, OVER_OTHER);

        assert_eq!(h.modes.find_tab(moved), Some(other));
        assert_eq!(h.modes.registry().len(), 2, "no window opened");
        assert_eq!(
            tab_titles(h.modes.workspace(other).expect("other")),
            ["b", "c"]
        );
        assert!(h.closed_sessions().is_empty());
    }

    #[test]
    fn a_tab_dropped_over_no_window_opens_a_new_window_under_the_pointer() {
        let (mut h, main, other) = placed_central_with_other_window();
        let moved = h.open_session("c", "s3").tab;
        let gap = Point::new(900.0, 100.0);
        assert_eq!(
            h.modes.drop_spot(main, Some(gap)),
            DropSpot::Desktop(Some(gap))
        );

        h.drag_to(main, moved, gap);

        let new = h.modes.find_tab(moved).expect("moved");
        assert_ne!(new, main);
        assert_ne!(new, other);
        assert_eq!(h.modes.registry().len(), 3);
        let opened_at = match moved_tab_request(Some(gap)).settings().position {
            Position::Specific(at) => at,
            position => panic!("opened at {position:?}"),
        };
        assert_eq!(opened_at, gap - DROP_GRAB_OFFSET);
        assert!(matches!(
            moved_tab_request(None).settings().position,
            Position::Default
        ));
    }

    #[test]
    fn without_window_positions_a_drop_over_another_window_opens_a_new_window() {
        let (mut h, main, other) = central_with_other_window();
        let moved = h.open_session("c", "s3").tab;
        assert_eq!(
            h.modes.drop_spot(main, Some(OVER_OTHER)),
            DropSpot::Desktop(None)
        );
        assert_eq!(h.modes.drop_spot(main, None), DropSpot::Desktop(None));

        h.drag_to(main, moved, OVER_OTHER);

        let new = h.modes.find_tab(moved).expect("moved");
        assert_ne!(new, other, "the other window cannot be found");
        assert_ne!(new, main);
        assert_eq!(h.modes.registry().len(), 3);
    }

    #[test]
    fn the_only_tab_of_a_secondary_window_dropped_on_main_moves_and_its_window_closes() {
        let (mut h, main, other) = placed_central_with_other_window();
        let tab = h
            .modes
            .workspace(other)
            .and_then(|workspace| workspace.tabs().next())
            .map(Tab::id)
            .expect("tab");

        h.drag_to(other, tab, OVER_MAIN);

        assert_eq!(h.modes.find_tab(tab), Some(main));
        assert_eq!(
            h.modes.registry().info(other).map(|i| i.lifecycle),
            Some(Lifecycle::Closing)
        );
        h.window_event(other, window::Event::Closed);
        assert_eq!(secondary_windows(&h.modes), []);
    }

    #[test]
    fn the_only_tab_of_main_dropped_on_another_window_moves_and_main_stays_with_an_empty_tile() {
        let (mut h, main, other) = placed_central_with_other_window();
        let tab = h
            .modes
            .main_workspace()
            .and_then(|workspace| workspace.tabs().next())
            .map(Tab::id)
            .expect("tab");

        h.drag_to(main, tab, OVER_OTHER);

        assert_eq!(h.modes.find_tab(tab), Some(other));
        assert_eq!(
            h.modes.registry().info(main).map(|i| i.lifecycle),
            Some(Lifecycle::Open)
        );
        let workspace = h.modes.main_workspace().expect("main keeps its workspace");
        assert_eq!(workspace.tabs().count(), 0);
        assert_eq!(workspace.tile_count(), 1);
    }

    #[test]
    fn a_drop_inside_the_source_window_moves_nothing() {
        let (mut h, main, _other) = placed_central_with_other_window();
        let tab = h.open_session("c", "s3").tab;
        let inside = Point::new(400.0, 300.0);
        assert_eq!(h.modes.drop_spot(main, Some(inside)), DropSpot::Source);

        h.drag_to(main, tab, inside);

        assert_eq!(h.modes.find_tab(tab), Some(main));
        assert_eq!(h.modes.registry().len(), 2);
    }

    #[test]
    fn a_drop_under_a_modal_or_after_escape_moves_nothing() {
        let (mut h, main, _other) = placed_central_with_other_window();
        let tab = h.open_session("c", "s3").tab;

        h.modes.set_modal(true);
        h.drag_to(main, tab, OVER_OTHER);
        assert_eq!(h.modes.find_tab(tab), Some(main), "a modal is open");
        h.modes.set_modal(false);

        h.drag_outside(main, tab, OVER_OTHER);
        h.workspace(main, workspace::Message::DragCancelled);
        h.workspace(main, workspace::Message::DragReleased);
        assert_eq!(h.modes.find_tab(tab), Some(main), "Escape cancelled");
        assert_eq!(h.modes.registry().len(), 2);
    }

    #[test]
    fn a_session_list_main_window_takes_no_dropped_tab() {
        let mut h = Harness::new(WindowMode::SessionList);
        let main = h.modes.main_window();
        let a = h.open_session("a", "s1");
        h.place(main, Point::new(1000.0, 0.0), Size::new(800.0, 600.0));
        h.place(a.window, Point::ORIGIN, Size::new(800.0, 600.0));

        assert_eq!(
            h.modes.drop_spot(a.window, Some(Point::new(1100.0, 100.0))),
            DropSpot::Desktop(Some(Point::new(1100.0, 100.0)))
        );
    }

    // ---- Drop cues ----

    /// The windows whose workspace is outlined for an incoming tab.
    fn incoming(h: &Harness) -> Vec<window::Id> {
        h.modes
            .workspaces()
            .filter(|(_, workspace)| workspace.incoming_drop())
            .map(|(id, _)| id)
            .collect()
    }

    fn outgoing(h: &Harness, window: window::Id) -> Option<String> {
        h.modes
            .workspace(window)
            .and_then(Workspace::outgoing_drop)
            .map(str::to_owned)
    }

    /// [`placed_central_with_other_window`] plus a third window below main, holding "x", and a
    /// tab "c" in main to drag.
    fn three_placed_windows() -> (Harness, window::Id, window::Id, window::Id, TabId) {
        let (mut h, main, other) = placed_central_with_other_window();
        let spare = h.open_session("x", "s9").tab;
        let _ = h.modes.move_tab_to_new_window(spare);
        let third = h.modes.find_tab(spare).expect("moved");
        h.opened(third);
        h.place(third, Point::new(0.0, 800.0), Size::new(800.0, 600.0));
        let dragged = h.open_session("c", "s3").tab;
        (h, main, other, third, dragged)
    }

    #[test]
    fn a_drag_over_another_window_outlines_that_window_only_and_the_desktop_clears_it() {
        let (mut h, main, other, third, tab) = three_placed_windows();

        h.drag_outside(main, tab, OVER_OTHER);
        assert_eq!(incoming(&h), [other]);
        assert_ne!(third, other);
        assert_eq!(
            outgoing(&h, main),
            Some(strings::tab_drop_to_window(&h.modes.title(other)))
        );

        h.workspace(
            main,
            workspace::Message::DragMoved(Point::new(900.0, 100.0)),
        );
        assert!(incoming(&h).is_empty(), "the desktop is no window");
        assert_eq!(
            outgoing(&h, main).as_deref(),
            Some(strings::TAB_DROP_NEW_WINDOW)
        );

        h.workspace(
            main,
            workspace::Message::DragMoved(Point::new(100.0, 900.0)),
        );
        assert_eq!(incoming(&h), [third], "the cue follows the pointer");

        h.workspace(main, workspace::Message::DragCursorEntered);
        h.workspace(
            main,
            workspace::Message::DragMoved(Point::new(100.0, 100.0)),
        );
        assert!(incoming(&h).is_empty(), "back inside its own window");
        assert_eq!(outgoing(&h, main), None);
    }

    #[test]
    fn releasing_or_cancelling_a_drag_clears_every_cue() {
        let (mut h, main, other, _third, tab) = three_placed_windows();

        h.drag_outside(main, tab, OVER_OTHER);
        assert_eq!(incoming(&h), [other]);
        h.workspace(main, workspace::Message::DragCancelled);
        assert!(incoming(&h).is_empty(), "a cancel clears the target");
        assert_eq!(outgoing(&h, main), None, "a cancel clears the source");
        h.workspace(main, workspace::Message::DragReleased);
        assert_eq!(h.modes.find_tab(tab), Some(main));

        h.drag_outside(main, tab, OVER_OTHER);
        assert_eq!(incoming(&h), [other]);
        h.workspace(main, workspace::Message::DragReleased);
        assert_eq!(h.modes.find_tab(tab), Some(other));
        assert!(incoming(&h).is_empty(), "a release clears the target");
        assert_eq!(outgoing(&h, main), None, "a release clears the source");
    }

    #[test]
    fn a_drop_that_would_be_refused_shows_no_cue() {
        let (mut h, main, other, third, tab) = three_placed_windows();

        h.drag_outside(main, tab, OVER_OTHER);
        assert_eq!(incoming(&h), [other]);
        h.modes.set_modal(true);
        assert!(incoming(&h).is_empty(), "a modal clears the cues");
        h.workspace(main, workspace::Message::DragMoved(OVER_OTHER));
        assert!(incoming(&h).is_empty(), "no cue under a modal");
        assert_eq!(outgoing(&h, main), None);
        h.workspace(main, workspace::Message::DragCancelled);
        h.modes.set_modal(false);

        // The only tab of the third window cannot open a new window of its own.
        let alone = h
            .modes
            .workspace(third)
            .and_then(|workspace| workspace.tabs().next())
            .map(Tab::id)
            .expect("tab");
        h.drag_outside(third, alone, Point::new(900.0, 100.0));
        assert_eq!(outgoing(&h, third), None);
        assert!(incoming(&h).is_empty());
    }

    // ---- Session-list mode ----

    #[test]
    fn central_mode_opens_sessions_as_tabs_of_the_main_window() {
        let mut h = Harness::new(WindowMode::Central);
        let main = h.modes.main_window();

        let first = h.open_session("a", "s1");
        let second = h.open_session("b", "s2");

        assert_eq!((first.window, second.window), (main, main));
        assert_eq!(h.modes.registry().len(), 1);
    }

    #[test]
    fn session_list_opens_each_session_in_its_own_independently_closable_window() {
        let mut h = Harness::new(WindowMode::SessionList);
        let tracker = h.modes.live_tracker().clone();

        let first = h.open_session("router", "s1");
        let second = h.open_session("switch", "s2");

        assert_ne!(first.window, second.window);
        assert_ne!(first.window, h.modes.main_window());
        assert_eq!(h.modes.registry().len(), 3);
        assert_eq!(tracker.live(), 2);
        for placement in [first, second] {
            assert_eq!(h.modes.role(placement.window), Some(WindowRole::Workspace));
            assert_eq!(h.modes.find_tab(placement.tab), Some(placement.window));
        }

        h.window_event(first.window, window::Event::Closed);

        assert_eq!(tracker.live(), 1, "the closed window's tab is dropped");
        assert_eq!(h.closed_sessions(), [Some("s1".to_owned())]);
        assert!(h.modes.workspace(first.window).is_none());
        assert_eq!(h.modes.find_tab(second.tab), Some(second.window));
        assert_eq!(h.modes.registry().len(), 2);
        assert!(!h.modes.is_shutting_down());

        h.window_event(second.window, window::Event::Closed);
        assert_eq!(tracker.live(), 0);
        assert_eq!(h.closed_sessions(), [Some("s2".to_owned())]);
        assert_eq!(h.modes.registry().len(), 1, "only the main window remains");
    }

    #[test]
    fn a_secondary_window_closes_when_its_last_tab_closes() {
        let mut h = Harness::new(WindowMode::SessionList);
        let placement = h.open_session("router", "s1");

        h.workspace(
            placement.window,
            workspace::Message::CloseTab(placement.tab),
        );

        let info = h
            .modes
            .registry()
            .info(placement.window)
            .expect("until iced reports it");
        assert_eq!(info.lifecycle, windows::Lifecycle::Closing);
        assert_eq!(h.closed_sessions(), [Some("s1".to_owned())]);
        h.window_event(placement.window, window::Event::Closed);
        assert_eq!(h.modes.registry().len(), 1);
    }

    #[test]
    fn closing_the_main_window_shuts_every_window_down_and_keeps_the_saved_layout() {
        let mut h = Harness::new(WindowMode::Central);
        let config = h.dir.path().to_owned();
        h.modes.load_persisted(&config);
        let main = h.modes.main_window();
        h.open_session("a", "s1");
        let moved = h.open_session("b", "s2").tab;
        h.open_session("c", "s3");
        h.drag_out(main, moved);
        let saved_before =
            std::fs::read_to_string(config.join("workspace-layout.toml")).expect("layout saved");

        h.window_event(main, window::Event::Closed);

        assert!(h.modes.is_shutting_down());
        assert_eq!(h.modes.live_tracker().live(), 0);
        let mut sessions = h.closed_sessions();
        sessions.sort();
        assert_eq!(
            sessions,
            [
                Some("s1".to_owned()),
                Some("s2".to_owned()),
                Some("s3".to_owned())
            ]
        );
        let saved_after = std::fs::read_to_string(config.join("workspace-layout.toml"))
            .expect("layout still there");
        assert_eq!(saved_after, saved_before);

        // Late messages after the shutdown are ignored.
        h.open_session("late", "s4");
        h.workspace(main, workspace::Message::CloseAll);
    }

    // ---- Remote displays follow their window's focus ----

    /// Hands the message `make` builds from the display of `tab` back to its workspace, as the
    /// widget would.
    fn display_message(
        h: &mut Harness,
        window: window::Id,
        tab: TabId,
        make: impl FnOnce(&RemoteDisplay) -> remote_display::Message,
    ) {
        let workspace = h.modes.workspace_mut(window).expect("workspace");
        let message = make(workspace.display_mut(tab).expect("display"));
        h.workspace(window, workspace::Message::RemoteDisplay(message));
    }

    fn display_holds_keyboard(h: &mut Harness, window: window::Id, tab: TabId) -> bool {
        h.modes
            .workspace_mut(window)
            .and_then(|workspace| workspace.display_mut(tab))
            .is_some_and(|display| display.has_keyboard())
    }

    /// A display tab in the main window that was clicked and holds a key down.
    fn held_display(h: &mut Harness) -> TabId {
        use transitus_display::{LocalInput, Scancode};

        let main = h.modes.main_window();
        let (placement, _) = h.modes.open_session(
            "desk",
            None,
            Content::RemoteDisplay(Box::new(RemoteDisplay::blank())),
        );
        let tab = placement.tab;
        display_message(h, main, tab, RemoteDisplay::click_message);
        display_message(h, main, tab, |display| {
            display.input_message(LocalInput::KeyPressed {
                scancode: Some(Scancode::CONTROL_LEFT),
                text: None,
                altgraph: false,
                repeat: false,
            })
        });
        h.modes.take_events();
        tab
    }

    #[test]
    fn a_hidden_display_follows_its_windows_focus_return() {
        let mut h = Harness::new(WindowMode::Central);
        let main = h.modes.main_window();
        let tab = held_display(&mut h);
        assert!(display_holds_keyboard(&mut h, main, tab));

        // No widget runs in these tests: the display is not drawn and hears nothing itself.
        h.window_event(main, window::Event::Unfocused);

        assert!(!display_holds_keyboard(&mut h, main, tab));
        let events = h.modes.take_events();
        assert!(
            matches!(
                &events[..],
                [(window, workspace::Event::RemoteDisplay {
                    tab: released,
                    event: remote_display::Event::Input(keys),
                })] if *window == main && *released == tab && keys.len() == 1
            ),
            "the held key is released once: {events:?}"
        );

        h.window_event(main, window::Event::Focused);

        assert!(display_holds_keyboard(&mut h, main, tab));
        assert!(
            h.modes.take_events().is_empty(),
            "nothing was held to release"
        );
    }

    #[test]
    fn a_display_hidden_while_its_window_regained_focus_takes_the_keyboard_again() {
        let mut h = Harness::new(WindowMode::Central);
        let main = h.modes.main_window();
        let tab = held_display(&mut h);
        // The window loses focus while the display is drawn: its widget reports it itself.
        display_message(&mut h, main, tab, |display| {
            display.window_focus_message(false)
        });
        // Another tab replaces it in the tile, so the display is hidden when focus returns.
        h.open_session("other", "s");
        h.window_event(main, window::Event::Focused);
        let pane = h.modes.workspace(main).expect("workspace").focused_pane();
        h.workspace(main, workspace::Message::TabPressed(pane, tab));
        h.workspace(main, workspace::Message::DragReleased);

        // The plain claim keeps the window state the display holds: it must be the real one.
        display_message(&mut h, main, tab, |display| {
            display.claim_message(transitus_display::Modifiers::default())
        });

        assert!(display_holds_keyboard(&mut h, main, tab));
    }

    #[test]
    fn another_windows_focus_events_leave_a_display_alone() {
        let mut h = Harness::new(WindowMode::Central);
        let main = h.modes.main_window();
        let spare = h.open_session("spare", "s2").tab;
        h.drag_out(main, spare);
        let other = h.modes.find_tab(spare).expect("the moved tab");
        assert_ne!(other, main);
        let tab = held_display(&mut h);

        h.window_event(other, window::Event::Unfocused);
        h.window_event(other, window::Event::Focused);

        assert!(display_holds_keyboard(&mut h, main, tab));
        assert!(h.modes.take_events().is_empty());
    }

    // ---- Focus, DPI, routing ----

    #[test]
    fn closing_the_focused_window_focuses_the_most_recently_used_window() {
        let mut h = Harness::new(WindowMode::SessionList);
        let main = h.modes.main_window();
        let a = h.open_session("a", "s1").window;
        let b = h.open_session("b", "s2").window;
        for id in [a, main, b] {
            h.window_event(id, window::Event::Focused);
        }

        h.window_event(b, window::Event::Closed);

        assert_eq!(h.modes.registry().focused(), Some(main));
    }

    #[test]
    fn a_dialog_goes_to_the_window_of_its_tab_or_to_the_one_used_last() {
        let mut h = Harness::new(WindowMode::SessionList);
        let main = h.modes.main_window();
        let a = h.open_session("a", "s1");
        let b = h.open_session("b", "s2");
        assert_ne!(a.window, b.window);

        assert_eq!(h.modes.window_for(DialogOwner::Tab(a.tab)), a.window);
        assert_eq!(h.modes.window_for(DialogOwner::Tab(b.tab)), b.window);
        assert_eq!(
            h.modes.window_for(DialogOwner::Tab(TabId::test(9999))),
            main,
            "a tab that is gone falls back to the main window"
        );
        assert_eq!(
            h.modes.window_for(DialogOwner::Recent),
            main,
            "none was focused"
        );

        h.window_event(a.window, window::Event::Focused);
        assert_eq!(h.modes.window_for(DialogOwner::Recent), a.window);
        h.window_event(b.window, window::Event::Focused);
        assert_eq!(h.modes.window_for(DialogOwner::Recent), b.window);
        h.window_event(main, window::Event::Focused);
        assert_eq!(h.modes.window_for(DialogOwner::Recent), main);

        h.window_event(b.window, window::Event::Focused);
        h.window_event(b.window, window::Event::Closed);
        assert_ne!(
            h.modes.window_for(DialogOwner::Recent),
            b.window,
            "a closed window gets no dialog"
        );
    }

    #[test]
    fn two_windows_report_their_own_scale_factor() {
        let mut h = Harness::new(WindowMode::SessionList);
        let main = h.modes.main_window();
        let other = h.open_session("a", "s1").window;

        h.send(Message::Window(windows::Message::ScaleFactor(main, 1.0)));
        h.send(Message::Window(windows::Message::ScaleFactor(other, 1.75)));
        assert_eq!(h.modes.registry().scale_factor(main), Some(1.0));
        assert_eq!(h.modes.registry().scale_factor(other), Some(1.75));

        h.window_event(main, window::Event::Rescaled(1.25));
        assert_eq!(h.modes.registry().scale_factor(main), Some(1.25));
        assert_eq!(h.modes.registry().scale_factor(other), Some(1.75));
    }

    #[test]
    fn messages_for_a_closed_window_are_dropped() {
        let mut h = Harness::new(WindowMode::SessionList);
        let placement = h.open_session("a", "s1");
        h.window_event(placement.window, window::Event::Closed);
        h.closed_sessions();

        h.workspace(
            placement.window,
            workspace::Message::Action(workspace::Action::NewTab),
        );

        assert_eq!(h.modes.live_tracker().live(), 0);
        assert!(h.modes.take_events().is_empty());
    }

    #[test]
    fn workspace_events_are_tagged_with_their_window() {
        let mut h = Harness::new(WindowMode::SessionList);
        let placement = h.open_session("a", "s1");
        h.modes
            .workspace_mut(placement.window)
            .expect("window")
            .open_content("b", None, placeholder());

        h.workspace(
            placement.window,
            workspace::Message::CloseTab(placement.tab),
        );

        let events = h.modes.take_events();
        assert!(matches!(
            events.as_slice(),
            [(window, workspace::Event::TabClosed { .. })] if *window == placement.window
        ));
    }

    #[test]
    fn every_window_follows_the_one_shared_escape_policy() {
        let shared = policy();
        let (mut modes, _) = WindowModes::new(WindowMode::SessionList, shared.clone());
        let (placement, _) = modes.open_session("a", None, placeholder());
        let copy = modes
            .workspace(placement.window)
            .expect("window")
            .escape_policy()
            .clone();

        // What a settings change or an admin policy does to the app's policy reaches the
        // session window too: no per-window copy can drift.
        shared.set(EscapePolicy::strict());

        assert!(copy.get().is_strict());
    }

    #[test]
    fn a_focused_panel_only_affects_the_main_window() {
        let mut h = Harness::new(WindowMode::Central);
        let main = h.modes.main_window();
        h.open_session("a", "s1");
        h.open_session("b", "s2");
        let tab = h
            .modes
            .main_workspace()
            .and_then(Workspace::active_tab)
            .map(Tab::id);
        h.drag_out(main, tab.expect("tab"));
        let other = secondary_windows(&h.modes)[0];

        h.modes.set_panel_focus(true);

        assert_eq!(
            h.modes.main_workspace().map(Workspace::has_keyboard_focus),
            Some(false)
        );
        assert_eq!(
            h.modes.workspace(other).map(Workspace::has_keyboard_focus),
            Some(true)
        );
        h.modes.set_panel_focus(false);
        assert_eq!(
            h.modes.main_workspace().map(Workspace::has_keyboard_focus),
            Some(true)
        );
    }

    fn keyboards(modes: &WindowModes) -> Vec<bool> {
        modes
            .workspaces()
            .map(|(_, workspace)| workspace.has_keyboard_focus())
            .collect()
    }

    #[test]
    fn a_modal_takes_the_keyboard_of_every_window_and_windows_opened_meanwhile() {
        let mut h = Harness::new(WindowMode::Central);
        let main = h.modes.main_window();
        for (title, session) in [("a", "s1"), ("b", "s2"), ("c", "s3")] {
            h.open_session(title, session);
        }
        let active = |h: &Harness| {
            h.modes
                .main_workspace()
                .and_then(Workspace::active_tab)
                .map(Tab::id)
                .expect("tab")
        };
        h.drag_out(main, active(&h));
        assert_eq!(keyboards(&h.modes), [true, true]);

        assert!(h.modes.set_modal(true));
        assert!(!h.modes.set_modal(true), "nothing changes twice");
        assert_eq!(keyboards(&h.modes), [false, false]);
        // A window opened while the dialog is up (a drop is ignored then, so move it directly).
        let _ = h.modes.move_tab_to_new_window(active(&h));
        assert_eq!(secondary_windows(&h.modes).len(), 2);
        assert_eq!(keyboards(&h.modes), [false, false, false]);

        h.modes.set_panel_focus(true);
        assert!(h.modes.set_modal(false));
        assert_eq!(
            keyboards(&h.modes),
            [false, true, true],
            "a focused panel keeps the main window's keyboard"
        );
        h.modes.set_panel_focus(false);
        assert_eq!(keyboards(&h.modes), [true, true, true]);
    }

    #[test]
    fn a_modal_releases_the_keys_a_monitor_window_holds_for_its_session() {
        let mut h = Harness::new(WindowMode::Central);
        let tab = TabId::test(7);
        let layout = transitus_display::MonitorLayout::new([transitus_display::Monitor {
            name: String::new(),
            x: 0,
            y: 0,
            width: 640,
            height: 480,
            scale: 1.0,
            primary: true,
        }])
        .expect("layout");
        let surfaces = transitus_display::DesktopSurfaces::per_monitor(&layout).expect("surfaces");
        let (group, _task) =
            h.modes
                .open_monitor_windows(tab, &layout, surfaces.framebuffers().cloned(), 1.0);
        let window = h
            .modes
            .registry
            .ids_with_role(WindowRole::RemoteMonitor)
            .next()
            .expect("window");
        let display = h.modes.monitor_displays_mut(group).remove(0);
        let messages = [
            display.click_message(),
            display.input_message(transitus_display::LocalInput::KeyPressed {
                scancode: Some(transitus_display::Scancode::SHIFT_LEFT),
                text: None,
                altgraph: false,
                repeat: false,
            }),
        ];
        for message in messages {
            h.send(Message::Monitor(monitor_windows::Message::for_test(
                window, message,
            )));
        }
        h.modes.take_events();

        assert!(h.modes.set_modal(true));

        let events = h.modes.take_events();
        assert!(
            matches!(
                events.as_slice(),
                [(id, workspace::Event::RemoteDisplay { tab: owner, .. })]
                    if *id == window && *owner == tab
            ),
            "{events:?}"
        );
        assert_eq!(h.modes.monitor_displays_mut(group).len(), 1);
    }

    #[test]
    fn a_monitor_window_taking_the_keyboard_reports_it_once_for_its_owner() {
        let mut h = Harness::new(WindowMode::Central);
        let tab = TabId::test(7);
        let layout = transitus_display::MonitorLayout::new([transitus_display::Monitor {
            name: String::new(),
            x: 0,
            y: 0,
            width: 640,
            height: 480,
            scale: 1.0,
            primary: true,
        }])
        .expect("layout");
        let surfaces = transitus_display::DesktopSurfaces::per_monitor(&layout).expect("surfaces");
        let (group, _task) =
            h.modes
                .open_monitor_windows(tab, &layout, surfaces.framebuffers().cloned(), 1.0);
        let window = h
            .modes
            .registry
            .ids_with_role(WindowRole::RemoteMonitor)
            .next()
            .expect("window");
        h.opened(window);
        h.modes.take_events();
        let click = |h: &mut Harness| {
            let message = h
                .modes
                .monitor_displays_mut(group)
                .remove(0)
                .click_message();
            h.send(Message::Monitor(monitor_windows::Message::for_test(
                window, message,
            )));
            h.modes.take_events()
        };
        let gained = |events: &[(window::Id, workspace::Event)]| {
            events
                .iter()
                .filter(|(id, event)| {
                    *id == window
                        && matches!(event, workspace::Event::KeyboardGained { tab: t } if *t == tab)
                })
                .count()
        };

        assert_eq!(gained(&click(&mut h)), 1);
        assert_eq!(gained(&click(&mut h)), 0, "already holding the keyboard");

        let _ = h
            .modes
            .monitor_displays_mut(group)
            .remove(0)
            .release_keyboard();
        assert_eq!(gained(&click(&mut h)), 1, "regained after losing it");

        h.modes
            .monitor_displays_mut(group)
            .remove(0)
            .release_keyboard();
        h.modes.set_modal(true);
        h.modes.take_events();
        assert_eq!(
            gained(&click(&mut h)),
            0,
            "held back while a dialog is open"
        );
    }

    /// One monitor window of tab `tab`, opened and reported open.
    fn monitor_window(h: &mut Harness, tab: TabId) -> window::Id {
        let layout = transitus_display::MonitorLayout::new([transitus_display::Monitor {
            name: String::new(),
            x: 0,
            y: 0,
            width: 640,
            height: 480,
            scale: 1.0,
            primary: true,
        }])
        .expect("layout");
        let surfaces = transitus_display::DesktopSurfaces::per_monitor(&layout).expect("surfaces");
        let _ = h
            .modes
            .open_monitor_windows(tab, &layout, surfaces.framebuffers().cloned(), 1.0);
        let window = h
            .modes
            .registry
            .ids_with_role(WindowRole::RemoteMonitor)
            .next()
            .expect("window");
        h.opened(window);
        window
    }

    #[test]
    fn a_chord_from_a_monitor_windows_bar_reaches_its_owner_and_exit_closes_the_window() {
        use crate::widgets::action_bar::{Action, ExitFullscreen, KeyCombo, Message as BarMessage};

        let mut h = Harness::new(WindowMode::Central);
        let tab = TabId::test(7);
        let window = monitor_window(&mut h, tab);
        let press = |action| {
            Message::Monitor(monitor_windows::Message::bar_for_test(
                window,
                BarMessage::Pressed(action),
            ))
        };

        h.send(press(Action::Send(KeyCombo::CtrlAltDel)));
        let events = h.modes.take_events();
        let expected = KeyCombo::CtrlAltDel.events();
        assert!(
            matches!(
                events.as_slice(),
                [(id, workspace::Event::RemoteDisplay {
                    tab: owner,
                    event: remote_display::Event::Input(sent),
                })] if *id == window && *owner == tab && *sent == expected
            ),
            "{events:?}"
        );

        h.send(press(Action::Lead(ExitFullscreen)));
        assert_eq!(
            h.modes.registry.info(window).map(|info| info.lifecycle),
            Some(windows::Lifecycle::Closing)
        );
    }

    /// A chrome that takes key chords only while its flag is set (a view-only session is not).
    struct Keys(std::sync::Arc<std::sync::atomic::AtomicBool>);

    impl Chrome for Keys {
        fn kind(&self) -> &str {
            "keys"
        }

        fn view<'a>(&'a self, display: &'a RemoteDisplay) -> Element<'a, workspace::Message> {
            display.view().map(workspace::Message::RemoteDisplay)
        }

        fn update(&mut self, _message: &ChromeMessage) -> Task<workspace::Message> {
            Task::none()
        }

        fn sends_keys(&self) -> bool {
            self.0.load(std::sync::atomic::Ordering::Relaxed)
        }
    }

    #[test]
    fn a_monitor_window_shows_the_chords_only_while_its_owner_tab_sends_keys() {
        use crate::widgets::action_bar::KeyCombo;
        use crate::widgets::named_button::ControlName;

        let mut h = Harness::new(WindowMode::Central);
        let (placement, _) = h.modes.open_session(
            "desk",
            None,
            Content::RemoteDisplay(Box::new(RemoteDisplay::blank())),
        );
        let flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        assert!(
            h.modes
                .attach_chrome(placement.tab, Box::new(Keys(std::sync::Arc::clone(&flag))))
        );
        let window = monitor_window(&mut h, placement.tab);
        let buttons = |h: &Harness| -> Vec<String> {
            crate::widgets::annotated::probe::collect::<ControlName, Message>(
                h.modes.monitor_window_view(window),
            )
            .into_iter()
            .map(|name| name.name)
            .collect()
        };

        assert_eq!(buttons(&h), [strings::ACTION_BAR_EXIT_FULLSCREEN]);
        flag.store(true, std::sync::atomic::Ordering::Relaxed);
        let chord = strings::key_combo_label(KeyCombo::CtrlAltDel);
        assert!(buttons(&h).iter().any(|name| name == chord));
    }

    /// A chrome that keeps the full-screen changes it hears.
    struct Heard(std::sync::Arc<std::sync::Mutex<Vec<FullscreenChange>>>);

    impl Chrome for Heard {
        fn kind(&self) -> &str {
            "heard"
        }

        fn view<'a>(&'a self, display: &'a RemoteDisplay) -> Element<'a, workspace::Message> {
            display.view().map(workspace::Message::RemoteDisplay)
        }

        fn update(&mut self, message: &ChromeMessage) -> Task<workspace::Message> {
            if let Some(change) = message.payload::<FullscreenChange>() {
                self.0.lock().expect("heard").push(*change);
            }
            Task::none()
        }
    }

    #[test]
    fn full_screen_from_a_tab_display_is_its_windows_and_every_remote_tab_hears_of_it() {
        use FullscreenChange::{Entered, Joined, Left};

        let mut h = Harness::new(WindowMode::Central);
        let main = h.modes.main_window();
        let open = |h: &mut Harness| {
            let display = RemoteDisplay::blank();
            let id = display.id();
            let content = Content::RemoteDisplay(Box::new(display));
            let (placement, _) = h.modes.open_session("desk", None, content);
            let heard = std::sync::Arc::default();
            let chrome = Heard(std::sync::Arc::clone(&heard));
            assert!(h.modes.attach_chrome(placement.tab, Box::new(chrome)));
            (placement.tab, id, heard)
        };
        let heard = |log: &std::sync::Arc<std::sync::Mutex<Vec<FullscreenChange>>>| {
            log.lock().expect("heard").clone()
        };
        let (moved, _, moved_heard) = open(&mut h);
        let (_, display, stays_heard) = open(&mut h);
        h.modes.take_events();
        let toggle = || {
            Message::Workspace(
                main,
                workspace::Message::RemoteDisplay(remote_display::Message::toggle_fullscreen(
                    display,
                )),
            )
        };

        h.send(toggle());
        assert!(h.modes.is_fullscreen(main));
        let events = h.modes.take_events();
        assert!(
            !events
                .iter()
                .any(|(_, event)| matches!(event, workspace::Event::RemoteDisplay { .. })),
            "the window's, not the session hosts': {events:?}"
        );
        assert_eq!(heard(&moved_heard), [Entered]);
        assert_eq!(heard(&stays_heard), [Entered]);

        let (_, _, joined_heard) = open(&mut h);
        assert_eq!(heard(&joined_heard), [Joined], "it opens folded");

        h.drag_out(main, moved);
        assert_ne!(h.modes.find_tab(moved), Some(main));
        assert_eq!(
            heard(&moved_heard),
            [Entered, Left],
            "its new window is not"
        );

        h.send(toggle());
        assert!(!h.modes.is_fullscreen(main));
        assert_eq!(heard(&stays_heard), [Entered, Left]);
        assert_eq!(heard(&joined_heard), [Joined, Left]);
        assert_eq!(heard(&moved_heard), [Entered, Left], "not its window");
    }

    #[test]
    fn a_menu_move_out_of_a_full_screen_window_tells_the_tab_it_left_full_screen() {
        use FullscreenChange::{Entered, Left};

        let mut h = Harness::new(WindowMode::Central);
        let main = h.modes.main_window();
        let display = RemoteDisplay::blank();
        let id = display.id();
        let (placement, _) =
            h.modes
                .open_session("desk", None, Content::RemoteDisplay(Box::new(display)));
        let log = std::sync::Arc::default();
        assert!(
            h.modes
                .attach_chrome(placement.tab, Box::new(Heard(std::sync::Arc::clone(&log))))
        );
        h.open_session("other", "s1");
        h.send(Message::Workspace(
            main,
            workspace::Message::RemoteDisplay(remote_display::Message::toggle_fullscreen(id)),
        ));

        let _ = h.modes.move_tab_to_new_window(placement.tab);

        assert_ne!(h.modes.find_tab(placement.tab), Some(main));
        assert_eq!(*log.lock().expect("heard"), [Entered, Left]);
    }

    #[test]
    fn switching_to_session_list_takes_the_full_screen_main_window_back_to_windowed() {
        let mut h = Harness::new(WindowMode::Central);
        let main = h.modes.main_window();
        let display = RemoteDisplay::blank();
        let id = display.id();
        let _ = h
            .modes
            .open_session("desk", None, Content::RemoteDisplay(Box::new(display)));
        h.send(Message::Workspace(
            main,
            workspace::Message::RemoteDisplay(remote_display::Message::toggle_fullscreen(id)),
        ));
        assert!(h.modes.is_fullscreen(main));

        let (decision, task) = h
            .modes
            .request_mode(WindowMode::SessionList, &mut h.settings);
        assert_eq!(decision, ModeDecision::NeedsConfirmation { tabs: 1 });
        assert_eq!(task.units(), 0);
        assert!(h.modes.is_fullscreen(main), "nothing changes yet");

        let task = h.modes.update(Message::ConfirmModeSwitch, &mut h.settings);
        assert_eq!(h.modes.mode(), WindowMode::SessionList);
        assert!(!h.modes.is_fullscreen(main));
        assert_eq!(task.units(), 1, "one windowed-mode request");

        let (decision, task) = h.modes.request_mode(WindowMode::Central, &mut h.settings);
        assert_eq!(decision, ModeDecision::Switched);
        assert_eq!(task.units(), 0);
        assert!(!h.modes.is_fullscreen(main));
    }

    #[test]
    fn switching_a_tabless_full_screen_main_window_to_session_list_leaves_full_screen() {
        let mut h = Harness::new(WindowMode::Central);
        let main = h.modes.main_window();
        h.modes.fullscreen.insert(main);

        let (decision, task) = h
            .modes
            .request_mode(WindowMode::SessionList, &mut h.settings);

        assert_eq!(decision, ModeDecision::Switched);
        assert!(!h.modes.is_fullscreen(main));
        assert_eq!(task.units(), 1, "one windowed-mode request");
    }

    #[test]
    fn switching_a_windowed_main_window_to_session_list_issues_no_mode_task() {
        let mut h = Harness::new(WindowMode::Central);
        let main = h.modes.main_window();
        h.open_session("a", "s1");
        let moved = h.open_session("b", "s2").tab;
        h.drag_out(main, moved);
        let other = secondary_windows(&h.modes)[0];
        h.modes.fullscreen.insert(other);

        let (decision, task) = h
            .modes
            .request_mode(WindowMode::SessionList, &mut h.settings);
        assert_eq!(decision, ModeDecision::NeedsConfirmation { tabs: 1 });
        assert_eq!(task.units(), 0);
        let task = h.modes.update(Message::ConfirmModeSwitch, &mut h.settings);
        assert_eq!(task.units(), 0, "the main window was not full screen");
        assert!(h.modes.is_fullscreen(other), "other windows keep theirs");
    }

    #[test]
    fn a_session_window_opened_under_a_modal_starts_without_the_keyboard() {
        let mut h = Harness::new(WindowMode::SessionList);
        h.modes.set_modal(true);
        let placement = h.open_session("a", "s1");
        assert_eq!(
            h.modes
                .workspace(placement.window)
                .map(Workspace::has_keyboard_focus),
            Some(false)
        );
        h.modes.set_modal(false);
        assert_eq!(
            h.modes
                .workspace(placement.window)
                .map(Workspace::has_keyboard_focus),
            Some(true)
        );
    }

    #[test]
    fn clicks_into_a_workspace_claim_the_keyboard_of_that_window_only() {
        let h = Harness::new(WindowMode::Central);
        let main = h.modes.main_window();
        let pane = h.modes.main_workspace().expect("central").focused_pane();
        let click = Message::Workspace(main, workspace::Message::Focus(pane));

        assert!(click.claims_keyboard_of(main));
        assert!(!click.claims_keyboard_of(window::Id::unique()));
        assert!(!Message::CancelModeSwitch.claims_keyboard_of(main));
    }

    #[test]
    fn only_the_unfocused_event_of_a_window_says_it_lost_focus() {
        let main = window::Id::unique();
        let event = |id, event| Message::Window(windows::Message::Event(id, event));

        assert!(event(main, window::Event::Unfocused).unfocuses(main));
        assert!(!event(main, window::Event::Unfocused).unfocuses(window::Id::unique()));
        assert!(!event(main, window::Event::Focused).unfocuses(main));
    }

    #[test]
    fn every_window_builds_a_view_title_and_subscription() {
        let mut h = Harness::new(WindowMode::Central);
        let main = h.modes.main_window();
        h.open_session("a", "s1");
        let tab = h.open_session("b", "s2").tab;
        h.drag_out(main, tab);
        let other = secondary_windows(&h.modes)[0];
        let theme = TerminalTheme::default();

        assert!(h.modes.main_workspace_view(theme).is_some());
        drop(h.modes.workspace_window_view(other, theme));
        drop(h.modes.workspace_window_view(window::Id::unique(), theme));
        assert_eq!(h.modes.title(main), strings::APP_NAME);
        assert_eq!(h.modes.title(window::Id::unique()), strings::APP_NAME);
        drop(h.modes.subscription());
    }

    #[test]
    fn a_properties_window_opens_and_closes_without_touching_the_workspaces_or_the_app() {
        let mut h = Harness::new(WindowMode::Central);
        h.open_session("a", "s1");
        let request = WindowRequest::sized(Size::new(720.0, 640.0), Size::new(560.0, 420.0))
            .asking_before_close();

        let (id, _open) = h
            .modes
            .open_aux_window(WindowRole::SessionProperties, &request);
        h.opened(id);
        assert_eq!(h.modes.role(id), Some(WindowRole::SessionProperties));
        assert!(h.modes.workspace(id).is_none(), "no workspace of its own");
        assert_eq!(h.modes.title(id), strings::APP_NAME);
        assert_eq!(h.modes.focus_window(id).units(), 1);

        assert_eq!(h.modes.close_window(id).units(), 1);
        assert_eq!(h.modes.close_window(id).units(), 0, "asked once");
        h.window_event(id, window::Event::Closed);

        assert!(h.modes.role(id).is_none());
        assert!(!h.modes.is_shutting_down());
        assert_eq!(h.closed_sessions(), Vec::<Option<String>>::new());
        assert_eq!(h.modes.main_workspace().map(|w| w.tabs().count()), Some(1));
    }

    #[test]
    fn a_settings_window_has_its_own_title_and_closes_without_ending_the_app() {
        let mut h = Harness::new(WindowMode::Central);
        h.open_session("a", "s1");
        let request = WindowRequest::sized(Size::new(720.0, 640.0), Size::new(560.0, 420.0));

        let (id, _open) = h.modes.open_aux_window(WindowRole::Settings, &request);
        h.opened(id);
        assert_eq!(h.modes.title(id), strings::settings_window_title());
        assert!(h.modes.title_bar(id).is_some(), "the app draws its bar");

        h.window_event(id, window::Event::Closed);

        assert!(h.modes.role(id).is_none());
        assert!(!h.modes.is_shutting_down());
        assert_eq!(h.modes.main_workspace().map(|w| w.tabs().count()), Some(1));
    }

    fn display(x: i32, width: u32, primary: bool) -> Monitor {
        Monitor {
            name: String::new(),
            x,
            y: 0,
            width,
            height: 1080,
            scale: 1.0,
            primary,
        }
    }

    fn remembered(x: f32, maximized: bool) -> Geometry {
        Geometry {
            size: Size::new(1000.0, 700.0),
            position: Some(Point::new(x, 100.0)),
            maximized,
            scale: Some(1.0),
        }
    }

    #[test]
    fn the_main_window_opens_where_it_was_left_or_by_default_on_the_first_run() {
        let monitors = || vec![display(0, 1920, true), display(-1920, 1920, false)];
        let first_run = WindowModes::main_request(&ChildWindows::default(), || {
            panic!("no monitors are asked for on the first run")
        });
        assert_eq!(first_run.settings().size, MAIN_WINDOW_SIZE);
        assert!(matches!(first_run.settings().position, Position::Default));
        assert!(!first_run.settings().maximized);

        let mut children = ChildWindows::default();
        children.remember_main(remembered(-1500.0, true));
        let request = WindowModes::main_request(&children, monitors);
        let settings = request.settings();
        assert_eq!(settings.size, Size::new(1000.0, 700.0));
        assert!(
            matches!(settings.position, Position::Specific(at) if at == Point::new(-1500.0, 100.0))
        );
        assert!(settings.maximized);
        assert_eq!(settings.min_size, Some(MAIN_WINDOW_MIN_SIZE));

        let only_primary = || vec![display(0, 1920, true)];
        let request = WindowModes::main_request(&children, only_primary);
        assert!(
            matches!(request.settings().position, Position::Specific(at) if at == Point::new(460.0, 190.0)),
            "the monitor it was on is gone: {:?}",
            request.settings().position
        );
    }

    #[test]
    fn a_save_without_a_position_does_not_move_the_remembered_main_window() {
        let mut children = ChildWindows::default();
        children.remember_main(remembered(100.0, false));
        let mut positionless = remembered(100.0, false);
        positionless.position = None;
        positionless.size = Size::new(1100.0, 750.0);
        children.remember_main(positionless);

        let request = WindowModes::main_request(&children, || vec![display(0, 1920, true)]);
        assert_eq!(request.settings().size, Size::new(1100.0, 750.0));
        assert!(
            matches!(request.settings().position, Position::Specific(at) if at == Point::new(100.0, 100.0)),
            "{:?}",
            request.settings().position
        );
    }

    #[test]
    fn a_saved_secondary_window_opens_where_it_was_or_by_default() {
        let monitors = [display(0, 1920, true), display(-1920, 1920, false)];
        let request = WindowModes::saved_window_request(Some(remembered(-1500.0, true)), &monitors);
        let settings = request.settings();
        assert_eq!(settings.size, Size::new(1000.0, 700.0));
        assert!(
            matches!(settings.position, Position::Specific(at) if at == Point::new(-1500.0, 100.0))
        );
        assert!(settings.maximized);
        assert_eq!(settings.min_size, Some(WORKSPACE_WINDOW_MIN_SIZE));

        let gone =
            WindowModes::saved_window_request(Some(remembered(-1500.0, false)), &monitors[..1]);
        assert!(
            matches!(gone.settings().position, Position::Specific(at) if at == Point::new(460.0, 190.0)),
            "the monitor it was on is gone: {:?}",
            gone.settings().position
        );

        let unknown = WindowModes::saved_window_request(None, &monitors);
        assert_eq!(unknown.settings().size, WORKSPACE_WINDOW_SIZE);
        assert!(matches!(unknown.settings().position, Position::Default));
    }

    #[test]
    fn a_second_window_of_a_kind_with_many_windows_opens_offset_from_the_first() {
        let mut h = Harness::new(WindowMode::SessionList);
        let main = h.modes.main_window();
        h.window_event(main, window::Event::Moved(Point::new(100.0, 50.0)));
        let place = |h: &Harness, kind| match h
            .modes
            .child_request_on(kind, Vec::new)
            .settings()
            .position
        {
            Position::Specific(at) => at,
            other => panic!("not placed: {other:?}"),
        };

        for (kind, offset) in [(ChildKind::FileViewer, 32.0), (ChildKind::Settings, 0.0)] {
            let first = place(&h, kind);
            let (window, _task) = h.modes.open_child(kind);
            h.window_event(
                window,
                window::Event::Opened {
                    position: Some(first),
                    size: kind.default_size(),
                },
            );
            assert_eq!(
                place(&h, kind),
                Point::new(first.x + offset, first.y + offset),
                "{kind:?}"
            );
        }
    }

    #[test]
    fn the_main_window_is_saved_when_it_closes_and_when_it_loses_focus() {
        let mut h = Harness::new(WindowMode::SessionList);
        let main = h.modes.main_window();
        assert_eq!(h.modes.load_window_states(h.dir.path()), None);
        let saved = |h: &Harness| {
            let mut next = ChildWindows::default();
            assert_eq!(next.load(h.dir.path()), None);
            next.saved_main()
        };
        let move_to = |h: &mut Harness, at| {
            h.window_event(main, window::Event::Moved(at));
            h.send(Message::Window(windows::Message::Maximized(main, false)));
        };

        move_to(&mut h, Point::new(50.0, 60.0));
        assert_eq!(
            saved(&h),
            None,
            "nothing is written while the window is in use"
        );

        h.window_event(main, window::Event::Unfocused);
        let on_unfocus = saved(&h).expect("saved when focus is lost");
        assert_eq!(on_unfocus.position, Some(Point::new(50.0, 60.0)));
        assert_eq!(on_unfocus.size, Size::new(800.0, 600.0));

        move_to(&mut h, Point::new(70.0, 80.0));
        h.window_event(main, window::Event::Closed);
        assert_eq!(
            saved(&h).map(|geometry| geometry.position),
            Some(Some(Point::new(70.0, 80.0))),
            "saved when the main window closes"
        );
    }
}
