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
//! [`WindowModes::open_session_as`] puts a session where the mode wants it: a tab in the main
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

mod effects;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::str::FromStr;

use iced::widget::space;
use iced::{Element, Point, Size, Subscription, Task, Vector, window};
use transitus_core::model::RdpBarPosition;
use transitus_core::settings::{TitleBarStyle, WindowMode};
use transitus_display::Monitor;
use transitus_term::security_gate::SharedEscapePolicy;

pub use self::effects::Effects;
use crate::child_window::{ChildKind, ChildWindows, Surroundings};
use crate::dialogs::home::DialogOwner;
use crate::dialogs::popup::{self, Popup};
use crate::files::FilesTab;
use crate::monitor_windows::{self, MonitorGroup, MonitorWindows};
use crate::monitors;
use crate::settings_screen::SettingsModel;
use crate::strings;
use crate::title_bar::{self, Command, Grip, NameClick, TitleBar};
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

/// Where [`WindowModes::open_session_as`] put a session.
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
    #[cfg(test)]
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

    /// The open tab `tab`, in whichever window it is.
    pub fn tab(&self, tab: TabId) -> Option<&Tab> {
        self.workspaces()
            .flat_map(|(_, workspace)| workspace.tabs())
            .find(|candidate| candidate.id() == tab)
    }

    /// The session key of tab `tab` read as a `K`; `None` when the tab is gone, has no key, or
    /// its key is another integration's.
    pub fn session_key<K: FromStr>(&self, tab: TabId) -> Option<K> {
        self.tab(tab)?.session()?.parse().ok()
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

    /// Sends the sessions opened from now on to the focused tile of workspace window `window`
    /// (a tile's connect prompt asked for them there) until `None` is set; a window that is
    /// gone leaves the mode's own placement.
    pub fn set_open_target(&mut self, window: Option<window::Id>) {
        self.open_target = window;
    }

    /// [`Self::open_session_as`] a tab saved with the layout.
    #[cfg(any(test, feature = "screenshots"))]
    pub fn open_session(
        &mut self,
        title: impl Into<String>,
        session: Option<String>,
        content: Content,
    ) -> (SessionPlacement, Task<Message>) {
        self.open_session_as(title, session, content, false)
    }

    /// Opens a session in the open target's window, else where the mode wants it (see the
    /// module docs). A `transient` tab (a one-time connect's) is never saved with the layout.
    pub fn open_session_as(
        &mut self,
        title: impl Into<String>,
        session: Option<String>,
        content: Content,
        transient: bool,
    ) -> (SessionPlacement, Task<Message>) {
        let open = move |workspace: &mut Workspace| {
            if transient {
                workspace.open_transient_content(title, session, content)
            } else {
                workspace.open_content(title, session, content)
            }
        };
        let target = self
            .open_target
            .filter(|window| self.workspace(*window).is_some())
            .or_else(|| self.main_workspace.is_some().then_some(self.main));
        if let Some(window) = target
            && let Some(workspace) = self.workspace_mut(window)
        {
            let tab = open(workspace);
            return (SessionPlacement { window, tab }, Task::none());
        }
        let (window, tab, task) = self.open_workspace_window(open);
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

    /// The title bar the app draws on window `id`; `None` while the OS draws it, or for a
    /// window that has none.
    pub fn title_bar(&self, id: window::Id) -> Option<TitleBar> {
        self.registry
            .draws_title_bar(id)
            .then(|| TitleBar::new(self.registry.is_maximized(id), self.grip.is_armed(id)))
    }

    /// Where a click on the app name in a title bar stands at `now`.
    pub fn take_name_click(&mut self, now: std::time::Instant) -> NameClick {
        self.grip.take_name_click(now)
    }

    /// Switches who draws the title bars, for the open windows and the next ones.
    pub fn set_title_bar(&mut self, style: TitleBarStyle) -> Task<Message> {
        self.registry.set_title_bar(style)
    }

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
    #[cfg(test)]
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
mod tests;
