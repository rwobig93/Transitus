//! The center workspace: tabs and tiling. [`Workspace`] owns every terminal (and, later, remote
//! display) the user has open, arranged as tiles that each hold a tab bar.
//!
//! # Model
//!
//! - A **tile** ([`tabs::Tile`]) is one region of the layout with its own tab bar and one active
//!   tab whose content fills the tile.
//! - The **tiling** ([`tiling::Tiling`]) arranges tiles with iced's `pane_grid`: split, drag the
//!   dividers to resize, maximize one tile and restore, move focus by direction.
//! - A **tab** ([`Tab`]) holds a [`Content`] (a terminal today; the remote display adds a variant for remote
//!   displays), a title and an optional opaque session key.
//! - Dragging a tab onto the middle of a tile moves it there, onto a tile edge splits a new tile
//!   off that side, onto another tab's slot reorders or inserts. Dragging a tab out of the
//!   window emits [`Event::TabDraggedOut`].
//! - A tab bar that holds more tabs than fit scrolls sideways (`tab_scroll`): [`Workspace::update`]
//!   returns a task that brings a newly active tab, or the tab slot a dragged tab entered, into
//!   view. Changes made through the host API are picked up by the next update.
//!
//! Plain types carry all behaviour and are unit tested (`tabs`, `tiling`, `persist`); the
//! `pane_grid` glue is thin. Only the active tab of a tile is drawn: hidden tabs and tiles hidden
//! by maximizing stay alive with their GPU resources until closed.
//!
//! # Teardown
//!
//! Every close path (tab button or shortcut, closing a tile, [`Workspace::close_all`], a
//! restore replacing the layout) moves the tab out of the layout, reports
//! [`Event::TabClosed`] and drops it, which drops its terminal, grid and scrollback and (at the
//! next frame) its GPU buffers and atlas. [`Workspace::live_tracker`] counts live tabs so tests
//! can assert zero after closing everything; a session integration can take guards from it for
//! its own resources. Scrollback may hold sensitive text, so dropping promptly matters for
//! confidentiality as well as memory.
//!
//! # For other items
//!
//! - sessions: open a tab with [`Workspace::open_terminal`], keep its [`TabId`], feed the
//!   terminal through [`Workspace::terminal_mut`], and drain [`Workspace::take_events`] each
//!   update for [`Event::TerminalResized`] (resize the PTY) and [`Event::TabClosed`] (tear the
//!   transport down). After [`Event::LayoutRestored`] walk [`Workspace::tabs`] and reconnect
//!   tabs that have a session key.
//! - windows: consume [`Event::TabDraggedOut`]; [`Workspace::detach_tab`] takes the tab
//!   out without closing it and [`Workspace::attach_tab`] puts it into another workspace. There
//!   is one `Workspace` per window (`window_modes`); they share one [`LiveTracker`]
//!   ([`Workspace::with_tracker`], [`Workspace::empty`]) so a tab stays counted after it moves.
//!   [`Workspace::subscription`] tags each message with the window whose event produced it, so
//!   the host routes it to that window's workspace only.
//! - remote display: add a [`Content`] variant, its arms in `Content::view`/`kind`, and
//!   a kind name for the saved layout; nothing else changes.
//! - one remote display tab: RDP and VNC tabs are both a [`Content::RemoteDisplay`], so
//!   they share [`Message::RemoteDisplay`] routing, the keyboard claim and release on focus
//!   changes, and [`Event::RemoteDisplay`] for input, resize and full screen. What a protocol
//!   shows besides the display (VNC's bar and in-tab questions) is a
//!   [`Chrome`] on the tab ([`Workspace::attach_chrome`]): it draws the tab body, handles its own
//!   [`ChromeMessage`]s and names the tab in the saved layout. The host that owns the session
//!   reaches its chrome and display together with [`Workspace::display_tab_mut`]. A protocol
//!   without chrome (RDP) leaves it off.
//! - File sessions (SFTP, SCP): a [`Content::Files`] tab holds the session's file browser;
//!   its [`Message::Files`] carry the tab's own id and are routed to it here, and its host
//!   (`files`) reaches it with [`Workspace::files_mut`].
//!
//! # New tabs: the connect prompt
//!
//! A new tab (the **+** button, Ctrl+Shift+T, the empty tile's button) does not open an empty
//! terminal: it shows the connect bar (`widgets::connect_bar`) in the tile instead of its active
//! tab. There is one prompt per workspace and it lives in the focused tile: focus moving to
//! another tile, a press on a tab, or Escape (whichever control has focus), closes it and the
//! tile shows its active tab (or its empty state) again. Picking a session or entering a host
//! closes it too and reports [`Event::OpenSession`] or [`Event::ConnectRequested`] with that tile
//! focused, so the host opens the new tab where the prompt was. The host answers the prompt's
//! searches ([`Workspace::take_prompt_query`], [`Workspace::set_prompt_matches`]). A new window and
//! a new split tile start with no tab and show the empty-tile view with its New connection button.
//!
//! # The tab menu
//!
//! Every tab has a context menu (`tab_menu`) with Disconnect, Reconnect, Properties, Close and
//! Close tabs to the right, Close tabs to the left and Close other tabs (of the tab's tile).
//! A right press on any tab opens it ([`Message::TabMenu`]); so do the Menu key and Shift+F10
//! on a tab that has keyboard focus ([`Message::TabMenuKey`]), which a user reaches by moving
//! focus out of the terminal (F6) and tabbing to the tab. A click never focuses a tab, so the
//! terminal keeps those keys until then. The workspace does not know whether a tab has a
//! connection or a saved session: the host answers every update with
//! [`Workspace::set_open_tab_menu`], and chosen items other than the closes come back as
//! [`Event::TabAction`] (the closes close tabs like their buttons, each reported by
//! [`Event::TabClosed`]; the workspace itself enables the three that close several). Enter typed into the terminal of
//! a tab whose session is down is not sent: it is reported as [`Event::ReconnectRequested`].
//! A tab a script's run holds ([`Workspace::set_tab_holds`]) takes no user input at all and never
//! has keyboard focus; its Enter reconnects nothing.
//!
//! # Persistence
//!
//! With [`Workspace::load_persisted`] the layout is saved to `workspace-layout.toml` in the
//! config directory after every change (divider drags are debounced) and offered for restore on
//! the next launch when it holds more than a fresh start does. Saving is paused while the offer
//! is open. A missing, corrupt or oversized file means a fresh start (see `persist`). The host
//! keeps the other windows' layouts in `workspace-windows.toml` ([`SavedWindows`]) and offers
//! each through [`Workspace::offer_restore`].
//!
//! # Shortcuts
//!
//! | Keys | Action |
//! |------|--------|
//! | Ctrl+Shift+T / Ctrl+Shift+W | New tab (the connect prompt) / close the active tab of the focused tile |
//! | Ctrl+Tab, Ctrl+Shift+Tab | Next / previous tab of the focused tile |
//! | Ctrl+Shift+E / Ctrl+Shift+O | Split the focused tile side by side / one above the other |
//! | Ctrl+Shift+X | Maximize / restore the focused tile |
//! | Ctrl+Shift+K | Remote display in the focused tile: take the keyboard, or give it back when it has it |
//! | Alt+Shift+Arrows | Move focus to the tile in that direction |
//! | Escape | Cancel a tab drag; close the connect prompt |
//!
//! Ctrl+Alt+arrows and F6/Shift+F6 belong to the panel framework and are never used here.
//!
//! Every chord above is reserved: a focused terminal does not send it to the host, even though
//! tmux or vim bind some (Ctrl+Tab, Ctrl+Shift+T). `chord_action` is the one definition and
//! `reserved_keys` the one list the terminal asks.
//!
//! # Under a modal dialog
//!
//! While the host says a modal dialog is open ([`Workspace::set_modal`]) the workspace owns no
//! keyboard: no terminal is focused (so none takes keys, IME events or Tab, or asks for the
//! IME), a remote display gives the keyboard back, the shortcuts above and the Escape of the
//! connect prompt are not listened for, and a shortcut or typed terminal input still
//! in flight is dropped. iced's modal backdrop only stops mouse presses, so this is what keeps a
//! key typed into a dialog (a password, a host-key answer) from reaching a session underneath. When
//! the last modal closes the focused tile's terminal gets the keyboard back without a click; a
//! remote display takes it by a click or Ctrl+Shift+K, never by itself.
//!
//! # Keyboard and remote displays
//!
//! A remote display holds the keyboard only after a click into it or Ctrl+Shift+K while its
//! tile has focus (`Action::DisplayKeyboard`; a keyboard-only user reaches the tile with
//! Alt+Shift+Arrows). The same chord gives the keyboard back, and so do F6, a tile change and
//! Ctrl+Tab. While the display holds it, every reserved chord above still acts here and is not
//! sent to the remote side (see `widgets::remote_display`); the tab's bar says so in words
//! (`widgets::remote_display::cue`). The chord's own modifiers are not sent on a claim.

mod content;
mod detach;
mod focus;
mod lifecycle;
mod persist;
mod persistence_api;
mod prompts;
mod routing;
mod tab_fit;
mod tab_index;
mod tab_menu;
mod tab_scroll;
mod tab_state;
mod tabs;
mod tiling;

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::time::Duration;

use iced::keyboard::key::Named;
use iced::keyboard::{self, Key};
use iced::widget::pane_grid::{self, Axis, Direction};
use iced::widget::{column, container, row, space, stack, text};
use iced::{
    Alignment, Element, Length, Padding, Point, Subscription, Task, event, mouse, time, window,
};
use transitus_core::model::{SessionAccent, SessionId};
use transitus_term::security_gate::SharedEscapePolicy;

pub use content::{
    Chrome, ChromeMessage, ConnState, Content, LiveGuard, LiveTracker, SessionOverlay, Tab, TabId,
    TabSessionTip, TabSignal, TitleRule,
};
pub use persist::{SavedLayout, SavedWindow, SavedWindows, WindowsStore};
use persist::{SavedTab, WorkspaceStore};
pub use tab_menu::{TabAction, TabMenu, TabMenuState};
use tab_scroll::TabScroll;
pub use tabs::DRAG_DEADBAND;
pub use tabs::Tile;
use tabs::{DragOutcome, DropTarget, TabDrag};
pub use tiling::Pane;
use tiling::{GridContext, Tiling};

use crate::files::{FilesTab, TabMessage};
use crate::panels::row_cues;
use crate::panels::session_tree::{ConnectMatch, QuickConnect};
use crate::panels::state::FileSplitPrefs;
use crate::settings_screen::RowId;
use crate::strings;
use crate::style;
use crate::viewer::ViewerRequest;
use crate::widgets::connect_bar::{self, ConnectBar};
use crate::widgets::failure_panel::FailureReport;
use crate::widgets::remote_display::{self, RemoteDisplay};
use crate::widgets::script_hold::ScriptHold;
use crate::widgets::terminal::{self, Terminal, TerminalTheme};
use crate::widgets::ui::ButtonKind;
use crate::windows::FromWindow;

/// How long after the last divider movement the layout is saved.
const RESIZE_SAVE_DELAY: Duration = Duration::from_millis(500);

/// Space between the banner and the tiles under it.
const BANNER_GAP: f32 = 4.0;

/// What the user asked to close.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CloseRequest {
    Tab(TabId),
    /// The tabs of a bulk close.
    Tabs(Vec<TabId>),
    Tile(Pane),
    All,
    /// Replacing every tab with the offered saved layout.
    Restore,
}

/// Something the host of the workspace must act on; drain with [`Workspace::take_events`].
#[derive(Clone, Debug, PartialEq)]
pub enum Event {
    /// A terminal's grid changed size; resize the remote PTY.
    TerminalResized {
        tab: TabId,
        rows: usize,
        cols: usize,
    },
    /// The user zoomed a terminal to `size`; `None` is back at the configured size.
    TerminalZoomed { tab: TabId, size: Option<f32> },
    /// A tab was closed and dropped; tear down whatever session it was bound to.
    TabClosed { tab: TabId, session: Option<String> },
    /// A tab was released outside the window, last seen at `at` (window coordinates; `None`
    /// when the pointer was never reported). Nothing has moved: the host moves the tab with
    /// [`Workspace::detach_tab`]; until it does the tab simply stays where it is.
    TabDraggedOut {
        tab: TabId,
        window: window::Id,
        at: Option<Point>,
    },
    /// The saved layout replaced the open tabs; reconnect the tabs that carry a session key.
    LayoutRestored,
    /// A remote display asks its session for something: input to send, a desktop size, the
    /// full-screen toggle.
    RemoteDisplay {
        tab: TabId,
        event: remote_display::Event,
    },
    /// A remote display took the keyboard: a click into it, its tile focused, or its window
    /// came back. The host may offer what was copied elsewhere meanwhile.
    KeyboardGained { tab: TabId },
    /// The connect prompt asks to connect ad hoc; its tile has focus, so the new tab opens there.
    ConnectRequested(QuickConnect),
    /// The connect prompt asks to open this saved session, likewise.
    OpenSession(SessionId),
    /// An item of a tab's menu was chosen: the host carries out `action` on that tab. Close is
    /// done by the workspace itself and never reported here.
    TabAction { tab: TabId, action: TabAction },
    /// Enter was pressed in the terminal of a disconnected tab: the host reconnects it if the
    /// session offers that. The key itself is not sent anywhere.
    ReconnectRequested { tab: TabId },
    /// A file-manager tab asks to show a file on this computer in a viewer window.
    ViewFile(ViewerRequest),
    /// A resize of a file-manager tab's areas ended: the host saves these sizes, which every
    /// browser shows already.
    FilesResized(FileSplitPrefs),
    /// A tab's failure panel asks to show the whole report.
    FailureDetail { tab: TabId, report: FailureReport },
    /// A tab's failure panel asks for the Settings window at the row that lifts what refused
    /// the connection.
    OpenSettings(RowId),
    /// Cancel script was pressed on the card over a tab a script's run holds: the host asks the
    /// run to stop (the tab stays held until it ends).
    CancelHold { tab: TabId },
    /// The user closed tabs a script's run holds, or several live sessions at once: nothing
    /// was closed. The host asks first and, when answered, closes with
    /// [`Workspace::perform_close`]. `held` names each held tab's script; `live` counts the
    /// sessions that are a reason to ask, none while that question is off.
    CloseConfirmRequested {
        request: CloseRequest,
        held: Vec<(TabId, String)>,
        live: usize,
    },
}

/// A tab taken out of the workspace without being closed ([`Workspace::detach_tab`]).
pub struct DetachedTab(Tab);

impl DetachedTab {
    #[cfg(test)]
    pub fn id(&self) -> TabId {
        self.0.id()
    }

    #[cfg(test)]
    pub fn title(&self) -> &str {
        self.0.title()
    }

    #[cfg(test)]
    pub fn session(&self) -> Option<&str> {
        self.0.session()
    }
}

/// Keyboard actions on the focused tile.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    NewTab,
    CloseTab,
    NextTab,
    PreviousTab,
    Focus(Direction),
    Split(Axis),
    ToggleMaximize,
    /// Ctrl+Shift+K: the remote display of the focused tile takes the keyboard, or gives it
    /// back when it holds it. Does nothing for a terminal tile.
    DisplayKeyboard,
}

impl Action {
    /// Every action, in the order the keyboard shortcuts window lists them.
    pub const ALL: [Self; 12] = [
        Self::NewTab,
        Self::CloseTab,
        Self::NextTab,
        Self::PreviousTab,
        Self::Split(Axis::Vertical),
        Self::Split(Axis::Horizontal),
        Self::ToggleMaximize,
        Self::Focus(Direction::Left),
        Self::Focus(Direction::Right),
        Self::Focus(Direction::Up),
        Self::Focus(Direction::Down),
        Self::DisplayKeyboard,
    ];

    /// The keys of the action's chord ([`chord_action`]), as shown to the user.
    pub const fn label(self) -> &'static str {
        match self {
            Self::NewTab => "Ctrl+Shift+T",
            Self::CloseTab => "Ctrl+Shift+W",
            Self::NextTab => "Ctrl+Tab",
            Self::PreviousTab => "Ctrl+Shift+Tab",
            Self::Split(Axis::Vertical) => "Ctrl+Shift+E",
            Self::Split(Axis::Horizontal) => "Ctrl+Shift+O",
            Self::ToggleMaximize => "Ctrl+Shift+X",
            Self::Focus(Direction::Left) => "Alt+Shift+Left",
            Self::Focus(Direction::Right) => "Alt+Shift+Right",
            Self::Focus(Direction::Up) => "Alt+Shift+Up",
            Self::Focus(Direction::Down) => "Alt+Shift+Down",
            Self::DisplayKeyboard => "Ctrl+Shift+K",
        }
    }

    /// What the action does.
    pub const fn describe(self) -> &'static str {
        match self {
            Self::NewTab => strings::KEYMAP_NEW_TAB,
            Self::CloseTab => strings::KEYMAP_CLOSE_TAB,
            Self::NextTab => strings::KEYMAP_NEXT_TAB,
            Self::PreviousTab => strings::KEYMAP_PREVIOUS_TAB,
            Self::Split(Axis::Vertical) => strings::KEYMAP_SPLIT_SIDE_BY_SIDE,
            Self::Split(Axis::Horizontal) => strings::KEYMAP_SPLIT_ABOVE_BELOW,
            Self::ToggleMaximize => strings::KEYMAP_TOGGLE_MAXIMIZE,
            Self::Focus(Direction::Left) => strings::KEYMAP_FOCUS_LEFT,
            Self::Focus(Direction::Right) => strings::KEYMAP_FOCUS_RIGHT,
            Self::Focus(Direction::Up) => strings::KEYMAP_FOCUS_UP,
            Self::Focus(Direction::Down) => strings::KEYMAP_FOCUS_DOWN,
            Self::DisplayKeyboard => strings::KEYMAP_DISPLAY_KEYBOARD,
        }
    }
}

/// Every event the workspace reacts to. Routed by `App::update` to [`Workspace::update`].
#[derive(Clone, Debug)]
pub enum Message {
    /// A terminal widget message, routed to the terminal with that id.
    Terminal(terminal::Message),
    Focus(Pane),
    Resized(pane_grid::ResizeEvent),
    PaneDragged(pane_grid::DragEvent),
    NewTab(Pane),
    TabPressed(Pane, TabId),
    CloseTab(TabId),
    CloseTile(Pane),
    CloseAll,
    #[cfg(any(test, feature = "screenshots"))]
    Split(Pane, Axis),
    #[cfg(test)]
    ToggleMaximize(Pane),
    Action(Action),
    /// The capture pill of this tab's status bar was pressed while it showed the opposite
    /// state: the display takes the keyboard (`true`) or gives it back (`false`).
    SetKeyboard(TabId, bool),
    DragMoved(Point),
    DragOver(DropTarget),
    DragLeave(DropTarget),
    /// The wheel turned over the tab bar of a tile and the bar did not use it: scroll the tabs
    /// by this many pixels (negative goes left).
    TabBarWheel(Pane, f32),
    /// The tab bar of a tile was scrolled to this offset in pixels.
    TabBarScrolled(Pane, f32),
    DragReleased,
    DragCancelled,
    DragCursorLeft(window::Id),
    DragCursorEntered,
    RestoreAccepted,
    RestoreDismissed,
    PersistTick,
    /// A remote display widget message, routed to the display with that id.
    RemoteDisplay(remote_display::Message),
    /// A message of a remote display tab's [`Chrome`], routed to the tab with that display id.
    Chrome(ChromeMessage),
    /// The connect prompt (see the module docs).
    ConnectBar(connect_bar::Message),
    /// A right press opened the menu of a tab; the point is relative to the tab.
    TabMenu(TabId, Point),
    /// The Menu key or Shift+F10 opened the menu of the tab that has keyboard focus.
    TabMenuKey(TabId),
    /// The open tab menu closed.
    TabMenuClose,
    /// An item of a tab's menu was chosen (see [`Event::TabAction`]).
    TabAction(TabId, TabAction),
    /// A message of a file-manager tab, routed to the tab with that id.
    Files(TabMessage),
    /// `Details` on a tab's failure panel (see [`Event::FailureDetail`]).
    FailureDetail(TabId, FailureReport),
    /// `Open settings` on a tab's failure panel (see [`Event::OpenSettings`]).
    OpenSettings(RowId),
    /// Cancel script on the card over a held tab (see [`Event::CancelHold`]).
    CancelHold(TabId),
    /// The pointer entered a tile's tab strip. The workspace ignores it; the app reads it to close
    /// a hover-opened panel overlay.
    TabStripEntered,
}

impl Message {
    /// Whether the user clicked into the workspace (a terminal, a tile, a tab), which takes
    /// keyboard focus back from a focused panel.
    pub fn claims_keyboard(&self) -> bool {
        match self {
            Self::Terminal(message) => message.is_focus_request(),
            Self::Focus(_) | Self::TabPressed(..) => true,
            Self::RemoteDisplay(message) => message.claims_keyboard(),
            Self::Files(message) => message.claims_keyboard(),
            // It may hand a display the keyboard a focused panel held.
            Self::Action(Action::DisplayKeyboard) => true,
            Self::SetKeyboard(_, claim) => *claim,
            _ => false,
        }
    }

    /// Whether this only moves the pointer over a remote display.
    pub fn is_pointer_move(&self) -> bool {
        matches!(self, Self::RemoteDisplay(message) if message.is_pointer_move())
    }

    /// Whether the pointer entered a tile's tab strip.
    pub fn is_tab_strip_entry(&self) -> bool {
        matches!(self, Self::TabStripEntered)
    }

    /// Whether handling this can change the layout. Terminal traffic (hover, sync) and drag
    /// tracking never do.
    fn changes_layout(&self) -> bool {
        !matches!(
            self,
            Self::Terminal(_)
                | Self::RemoteDisplay(_)
                | Self::PersistTick
                | Self::DragMoved(_)
                | Self::DragOver(_)
                | Self::DragLeave(_)
                | Self::TabBarWheel(..)
                | Self::TabBarScrolled(..)
                | Self::DragCursorEntered
                | Self::DragCursorLeft(_)
                | Self::Resized(_)
                | Self::Chrome(_)
                | Self::ConnectBar(_)
                | Self::TabMenu(..)
                | Self::TabMenuKey(_)
                | Self::TabMenuClose
                | Self::TabStripEntered
                | Self::Files(_)
                | Self::CancelHold(_)
        )
    }
}

/// The widget id of the connect prompt's input.
const PROMPT_INPUT_ID: &str = "workspace-connect-input";

/// The connect prompt shown in tile `pane` (see the module docs).
struct Prompt {
    pane: Pane,
    bar: ConnectBar,
}

/// Saving and restoring the layout.
#[derive(Default)]
struct Persistence {
    store: Option<WorkspaceStore>,
    /// The layout as last written (or loaded), to skip saves when nothing changed.
    saved: Option<SavedLayout>,
    /// A saved layout the user has not accepted or dismissed yet; saving is paused meanwhile.
    offer: Option<SavedLayout>,
    notice: Option<String>,
    /// A divider moved since the last save; saved after [`RESIZE_SAVE_DELAY`].
    resize_dirty: bool,
}

/// The tabs and tiles of the main window. See the module docs.
pub struct Workspace {
    tiling: Tiling,
    escape_policy: SharedEscapePolicy,
    tracker: LiveTracker,
    /// Numbers the default titles ("Terminal 3").
    tabs_opened: u32,
    drag: Option<TabDrag>,
    prompt: Option<Prompt>,
    tab_menu: TabMenu,
    events: Vec<Event>,
    persistence: Persistence,
    /// Whether this workspace may hold keyboard focus at all; false while a panel of its window
    /// has focus ([`set_keyboard_focus`](Self::set_keyboard_focus)).
    keyboard: bool,
    /// A modal dialog is open somewhere in the app ([`set_modal`](Self::set_modal)): the
    /// workspace holds no keyboard and acts on no key, whatever `keyboard` says.
    modal: bool,
    /// Whether the connect prompt turns bare `localhost` into a local shell
    /// ([`set_local_shells`](Self::set_local_shells)).
    local_shells: bool,
    /// Whether closing two or more live sessions at once asks first
    /// ([`set_confirm_live_close`](Self::set_confirm_live_close)).
    confirm_live_close: bool,
    /// Where each tile's tab bar was last scrolled to, to scroll a tile shown again to it.
    tab_offsets: HashMap<Pane, f32>,
    /// A tab dragged out of another window would move into this one
    /// ([`set_incoming_drop`](Self::set_incoming_drop)).
    incoming_drop: bool,
    /// Where the tab dragged out of this window would go, in words
    /// ([`set_outgoing_drop`](Self::set_outgoing_drop)).
    outgoing_drop: Option<String>,
}

impl Workspace {
    /// A workspace with one tile and no tabs: the tile shows its empty state with the New
    /// connection button. Debug builds with `TRANSITUS_DEV_TERMINAL_DEMO=1` start with two tiles
    /// and three tabs instead, each showing the terminal demo stream.
    #[cfg(test)]
    pub fn new(escape_policy: SharedEscapePolicy) -> Self {
        Self::with_tracker(escape_policy, LiveTracker::default())
    }

    /// Like [`new`](Self::new), counting its tabs with `tracker` (shared by every window).
    pub fn with_tracker(escape_policy: SharedEscapePolicy, tracker: LiveTracker) -> Self {
        #[cfg(debug_assertions)]
        {
            let mut workspace = Self::empty(escape_policy, tracker);
            if dev_demo_enabled() {
                let first = workspace.tiling.focus();
                workspace.open_new_terminal(first);
                workspace.open_new_terminal(first);
                if let Some(second) = workspace.tiling.split(first, Axis::Vertical) {
                    workspace.open_new_terminal(second);
                }
            }
            workspace
        }
        #[cfg(not(debug_assertions))]
        Self::empty(escape_policy, tracker)
    }

    /// A workspace with one empty tile, for a window that receives its tabs from elsewhere (a
    /// dragged-out tab, a session opened in its own window). It is not saved unless
    /// [`load_persisted`](Self::load_persisted) is called.
    pub fn empty(escape_policy: SharedEscapePolicy, tracker: LiveTracker) -> Self {
        Self {
            tiling: Tiling::new(),
            escape_policy,
            tracker,
            tabs_opened: 0,
            drag: None,
            prompt: None,
            tab_menu: TabMenu::default(),
            events: Vec::new(),
            persistence: Persistence::default(),
            keyboard: true,
            modal: false,
            local_shells: false,
            confirm_live_close: true,
            tab_offsets: HashMap::new(),
            incoming_drop: false,
            outgoing_drop: None,
        }
    }

    /// The escape-sequence policy every terminal of this workspace is created with.
    #[cfg(test)]
    pub fn escape_policy(&self) -> &SharedEscapePolicy {
        &self.escape_policy
    }

    /// The tile that has focus (it always exists).
    #[cfg(any(test, feature = "screenshots"))]
    pub fn focused_pane(&self) -> Pane {
        self.tiling.focus()
    }

    /// Every open tab.
    pub fn tabs(&self) -> impl Iterator<Item = &Tab> {
        self.tiling.tabs()
    }

    /// The active tab of the focused tile.
    pub fn active_tab(&self) -> Option<&Tab> {
        self.tiling.focused_tile()?.active_tab()
    }

    /// The tab showing in each tile (the active tab of every tile).
    pub fn visible_tabs(&self) -> impl Iterator<Item = &Tab> {
        self.tiling
            .tiles()
            .filter_map(|(_, tile)| tile.active_tab())
    }

    #[cfg(test)]
    pub fn tile_count(&self) -> usize {
        self.tiling.len()
    }

    /// Counts live tabs; see the module docs.
    #[cfg(any(test, feature = "screenshots"))]
    pub fn live_tracker(&self) -> &LiveTracker {
        &self.tracker
    }

    /// Takes the events the host must act on.
    pub fn take_events(&mut self) -> Vec<Event> {
        std::mem::take(&mut self.events)
    }

    /// A problem with the saved layout to show the user, if there is one.
    #[cfg(test)]
    pub fn notice(&self) -> Option<&str> {
        self.persistence.notice.as_deref()
    }

    pub fn update(&mut self, message: Message) -> Task<Message> {
        if self.modal && Self::blocked_by_modal(&message) {
            tracing::debug!("workspace input dropped: a modal dialog owns the keyboard");
            return Task::none();
        }
        let layout_changed = message.changes_layout();
        // The debounce timer saves a divider move that is still unsaved.
        let debounce_elapsed = matches!(message, Message::PersistTick);
        let was_maximized = self.tiling.maximized().is_some();
        let task = self.dispatch(message);
        self.settle();
        if layout_changed || debounce_elapsed {
            self.persist();
        }
        let restored = if was_maximized && self.tiling.maximized().is_none() {
            self.restore_tab_offsets()
        } else {
            Task::none()
        };
        Task::batch([task, restored, self.reveal_active()])
    }

    fn dispatch(&mut self, message: Message) -> Task<Message> {
        match message {
            Message::Terminal(message) => self.route_terminal(message),
            Message::Focus(pane) => {
                self.tiling.set_focus(pane);
            }
            Message::Resized(event) => {
                self.tiling.resize(event.split, event.ratio);
                self.persistence.resize_dirty = true;
            }
            Message::PaneDragged(pane_grid::DragEvent::Dropped { pane, target }) => {
                self.tiling.drop_pane(pane, target);
            }
            Message::PaneDragged(_) => {}
            Message::NewTab(pane) => return self.open_prompt(pane),
            Message::TabPressed(pane, id) => self.press_tab(pane, id),
            Message::CloseTab(id) => self.close_asking(CloseRequest::Tab(id)),
            Message::CloseTile(pane) => self.close_asking(CloseRequest::Tile(pane)),
            Message::CloseAll => self.close_asking(CloseRequest::All),
            #[cfg(any(test, feature = "screenshots"))]
            Message::Split(pane, axis) => self.split(pane, axis),
            #[cfg(test)]
            Message::ToggleMaximize(pane) => self.tiling.toggle_maximize(pane),
            Message::Action(action) => return self.act(action),
            Message::SetKeyboard(tab, claim) => return self.set_keyboard_of(tab, claim),
            Message::DragMoved(point) => self.with_drag(|drag| drag.moved(point)),
            Message::DragOver(target) => return self.drag_over(target),
            Message::TabBarWheel(pane, step) => return TabScroll::nudge(pane, step),
            Message::TabBarScrolled(pane, offset) => {
                self.tab_offsets.insert(pane, offset);
            }
            Message::DragLeave(target) => self.with_drag(|drag| drag.hover_left(target)),
            Message::DragCursorLeft(window) => self.with_drag(|drag| drag.cursor_left(window)),
            Message::DragCursorEntered => self.with_drag(TabDrag::cursor_entered),
            Message::DragReleased => self.finish_drag(),
            Message::DragCancelled => self.cancel_drag(),
            Message::RestoreAccepted => self.close_asking(CloseRequest::Restore),
            Message::RestoreDismissed => self.persistence.offer = None,
            Message::PersistTick => self.persistence.resize_dirty = false,
            Message::RemoteDisplay(message) => return self.route_display(message),
            Message::Chrome(message) => return self.route_chrome(&message),
            Message::ConnectBar(message) => self.route_prompt(message),
            Message::TabMenu(tab, at) if self.contains_tab(tab) => self.tab_menu.open_at(tab, at),
            Message::TabMenuKey(tab) if self.contains_tab(tab) => {
                self.tab_menu.open_on_content(tab);
            }
            Message::TabMenu(..) | Message::TabMenuKey(_) => {}
            Message::TabMenuClose => return self.tab_menu.close(),
            Message::TabStripEntered => {}
            Message::TabAction(tab, action) => self.tab_action(tab, action),
            Message::Files(message) => return self.route_files(message),
            Message::CancelHold(tab) => self.events.push(Event::CancelHold { tab }),
            Message::FailureDetail(tab, report) => {
                self.events.push(Event::FailureDetail { tab, report });
            }
            Message::OpenSettings(row) => self.events.push(Event::OpenSettings(row)),
        }
        Task::none()
    }

    /// The tiles, under an optional banner for a restore offer or a layout problem.
    pub fn view(&self, theme: TerminalTheme) -> Element<'_, Message> {
        let context = GridContext {
            theme,
            drag: self.drag.as_ref().filter(|drag| drag.is_active()),
            prompt: self
                .prompt
                .as_ref()
                .map(|prompt| (prompt.pane, &prompt.bar)),
            menu: Some(&self.tab_menu),
        };
        // Always two children, so the grid keeps its widget state when the banner comes and
        // goes; the gap below the banner belongs to it, so none shows without one.
        let banner: Element<'_, Message> = self.banner().map_or_else(
            || space().into(),
            |banner| {
                container(banner)
                    .padding(Padding::ZERO.bottom(BANNER_GAP))
                    .into()
            },
        );
        let content = column![banner, tiling::view(&self.tiling, &context)].height(Length::Fill);
        // The cue layer is always there, so the tiles keep their widget state when it shows.
        let cue = row_cues::window_drop_cue(
            if self.incoming_drop {
                Some(strings::TAB_DROP_HERE)
            } else {
                self.outgoing_drop.as_deref()
            },
            self.incoming_drop,
        );
        stack![content, cue]
            .width(Length::Fill)
            .height(Length::Fill)
            .into()
    }

    /// The restore offer or layout problem. Its buttons are focusable but the offer never takes
    /// focus by itself (a terminal that has the keyboard keeps it); Tab reaches them once a
    /// panel has focus (F6), as everywhere else in the main window.
    fn banner(&self) -> Option<Element<'_, Message>> {
        let content: Element<'_, Message> = if let Some(offer) = &self.persistence.offer {
            row![
                text(strings::workspace_restore_offer(
                    offer.tab_count(),
                    offer.tile_count()
                )),
                space::horizontal(),
                ButtonKind::Primary
                    .button(strings::WORKSPACE_RESTORE)
                    .on_press(Message::RestoreAccepted),
                ButtonKind::Secondary
                    .button(strings::WORKSPACE_RESTORE_DISMISS)
                    .on_press(Message::RestoreDismissed),
            ]
            .spacing(8)
            .align_y(Alignment::Center)
            .into()
        } else {
            text(self.persistence.notice.as_deref()?).size(13).into()
        };
        Some(
            container(content)
                .padding([4, 8])
                .width(Length::Fill)
                .style(style::card)
                .into(),
        )
    }

    /// Keyboard shortcuts unless a modal is open; pointer tracking while a tab is pressed;
    /// Escape while the connect prompt is open (not under a modal); the
    /// debounce timer while a divider move is unsaved. A drag keeps its listener under a modal so
    /// its release still ends it.
    ///
    /// Every message carries the window whose event produced it (see [`FromWindow`]): the host
    /// runs one workspace per window and hands each only its own window's messages. The
    /// release that ends a tab drag and the debounce timer carry `None`, so they reach the
    /// workspace wherever the pointer was released.
    pub fn subscription(&self) -> Subscription<FromWindow<Message>> {
        let mut subscriptions = Vec::new();
        if !self.modal {
            subscriptions.push(event::listen_with(key_event));
        }
        if self.drag.is_some() {
            subscriptions.push(event::listen_with(drag_event));
        }
        if self.prompt.is_some() && !self.modal {
            subscriptions.push(event::listen_with(prompt_event));
        }
        if self.persistence.resize_dirty {
            subscriptions
                .push(time::every(RESIZE_SAVE_DELAY).map(|_| (None, Message::PersistTick)));
        }
        Subscription::batch(subscriptions)
    }
}

/// The tab for one saved tab: a fresh terminal for `terminal`, a placeholder for a kind this
/// build cannot create and for a file-manager tab ([`content::KIND_FILES`]), which its session
/// replaces when it connects. `number` names tabs whose saved title is empty.
fn restored_tab(
    tracker: &LiveTracker,
    policy: &SharedEscapePolicy,
    saved: &SavedTab,
    number: u32,
) -> Tab {
    let title = if saved.title.is_empty() {
        strings::workspace_tab_title(number)
    } else {
        saved.title.clone()
    };
    let content = if saved.kind == content::KIND_TERMINAL {
        Content::Terminal(Box::new(Terminal::interim(policy.clone())))
    } else if saved.kind == content::KIND_REMOTE_DISPLAY {
        // A blank display the RDP integration reconnects on `Event::LayoutRestored`.
        Content::RemoteDisplay(Box::new(RemoteDisplay::blank()))
    } else {
        Content::Placeholder {
            kind: saved.kind.clone(),
        }
    };
    let mut tab = Tab::new(tracker, title, saved.session.clone(), content);
    tab.set_split_monitors(saved.split_monitors.clone());
    tab
}

/// Whether the terminal demo feed was requested (the same switch the terminal widget reads).
#[cfg(debug_assertions)]
fn dev_demo_enabled() -> bool {
    std::env::var_os("TRANSITUS_DEV_TERMINAL_DEMO").is_some_and(|value| value == "1")
}

/// The action a key press stands for, if any. See the module docs for the table. Key repeat
/// never counts: holding the keys must not open tab after tab.
pub fn shortcut(event: &keyboard::Event) -> Option<Action> {
    let keyboard::Event::KeyPressed {
        key,
        modifiers,
        repeat: false,
        ..
    } = event
    else {
        return None;
    };
    chord_action(key, *modifiers)
}

/// The action a key with these modifiers is the chord of, whether pressed or repeated. The one
/// definition of the workspace chords: [`shortcut`] acts on it and the terminal's reserved keys
/// (`reserved_keys`) ask it, so a chord added here is never also sent to a remote host.
pub fn chord_action(key: &Key, modifiers: keyboard::Modifiers) -> Option<Action> {
    let chord = modifiers.control() && modifiers.shift() && !modifiers.alt() && !modifiers.logo();
    let focus_chord =
        modifiers.alt() && modifiers.shift() && !modifiers.control() && !modifiers.logo();
    let tab_chord = modifiers.control() && !modifiers.alt() && !modifiers.logo();
    match key {
        Key::Character(c) if chord => match c.to_lowercase().as_str() {
            "t" => Some(Action::NewTab),
            "w" => Some(Action::CloseTab),
            "e" => Some(Action::Split(Axis::Vertical)),
            "o" => Some(Action::Split(Axis::Horizontal)),
            "x" => Some(Action::ToggleMaximize),
            "k" => Some(Action::DisplayKeyboard),
            _ => None,
        },
        Key::Named(Named::Tab) if tab_chord && modifiers.shift() => Some(Action::PreviousTab),
        Key::Named(Named::Tab) if tab_chord => Some(Action::NextTab),
        Key::Named(Named::ArrowLeft) if focus_chord => Some(Action::Focus(Direction::Left)),
        Key::Named(Named::ArrowRight) if focus_chord => Some(Action::Focus(Direction::Right)),
        Key::Named(Named::ArrowUp) if focus_chord => Some(Action::Focus(Direction::Up)),
        Key::Named(Named::ArrowDown) if focus_chord => Some(Action::Focus(Direction::Down)),
        _ => None,
    }
}

fn key_event(
    event: iced::Event,
    _status: event::Status,
    window: window::Id,
) -> Option<FromWindow<Message>> {
    match event {
        iced::Event::Keyboard(event) => {
            shortcut(&event).map(|action| (Some(window), Message::Action(action)))
        }
        _ => None,
    }
}

fn is_escape(event: &keyboard::Event) -> bool {
    matches!(
        event,
        keyboard::Event::KeyPressed {
            key: Key::Named(Named::Escape),
            ..
        }
    )
}

fn drag_event(
    event: iced::Event,
    _status: event::Status,
    window: window::Id,
) -> Option<FromWindow<Message>> {
    let message = match event {
        iced::Event::Mouse(mouse::Event::CursorMoved { position }) => Message::DragMoved(position),
        // Any window may see the release (no pointer capture on some platforms); it must end
        // the drag wherever it happens.
        iced::Event::Mouse(mouse::Event::ButtonReleased(mouse::Button::Left)) => {
            return Some((None, Message::DragReleased));
        }
        iced::Event::Mouse(mouse::Event::CursorLeft) => Message::DragCursorLeft(window),
        iced::Event::Mouse(mouse::Event::CursorEntered) => Message::DragCursorEntered,
        iced::Event::Keyboard(event) if is_escape(&event) => Message::DragCancelled,
        _ => return None,
    };
    Some((Some(window), message))
}

/// Escape closes the connect prompt wherever keyboard focus is, unless a control already used it
/// (the focused input, an open pick list), which would otherwise close it twice.
fn prompt_event(
    event: iced::Event,
    status: event::Status,
    window: window::Id,
) -> Option<FromWindow<Message>> {
    match event {
        iced::Event::Keyboard(event) if is_escape(&event) && status == event::Status::Ignored => {
            Some((
                Some(window),
                Message::ConnectBar(connect_bar::Message::Escape),
            ))
        }
        _ => None,
    }
}

/// Test helpers for what a subscription does with real events (shared with `app` tests).
#[cfg(test)]
pub(crate) mod test_support {
    use std::task::{Context, Poll, Waker};

    use iced::advanced::subscription::{self, into_recipes};
    use iced::futures::{StreamExt, stream};
    use iced::keyboard::key::{self, Named};
    use iced::keyboard::{self, Key, Location, Modifiers};
    use iced::{Subscription, event, window};

    /// Hands `events` (as happening in `window`, uncaptured) to every listener of
    /// `subscription` and returns what they produced. Timers produce nothing here.
    pub fn deliver<T: 'static>(
        subscription: Subscription<T>,
        window: window::Id,
        events: &[iced::Event],
    ) -> Vec<T> {
        let mut context = Context::from_waker(Waker::noop());
        let mut produced = Vec::new();
        for recipe in into_recipes(subscription) {
            let interactions: Vec<_> = events
                .iter()
                .cloned()
                .map(|event| subscription::Event::Interaction {
                    window,
                    event,
                    status: event::Status::Ignored,
                })
                .collect();
            let input = stream::iter(interactions).boxed();
            let mut output = recipe.stream(input);
            while let Poll::Ready(Some(item)) = output.poll_next_unpin(&mut context) {
                produced.push(item);
            }
        }
        produced
    }

    /// A key press of `key` with `modifiers`, typing `text`.
    pub fn key_press(key: Key, modifiers: Modifiers, text: Option<&str>) -> iced::Event {
        iced::Event::Keyboard(keyboard::Event::KeyPressed {
            modified_key: key.clone(),
            key,
            physical_key: key::Physical::Unidentified(key::NativeCode::Unidentified),
            location: Location::Standard,
            modifiers,
            text: text.map(Into::into),
            repeat: false,
        })
    }

    /// Ctrl+Shift+W: closes the active tab.
    pub fn close_tab_chord() -> iced::Event {
        key_press(
            Key::Character("w".into()),
            Modifiers::CTRL | Modifiers::SHIFT,
            None,
        )
    }

    /// The letter `x`, typed.
    pub fn typed_x() -> iced::Event {
        key_press(Key::Character("x".into()), Modifiers::empty(), Some("x"))
    }

    /// Enter, typed.
    pub fn enter() -> iced::Event {
        key_press(Key::Named(Named::Enter), Modifiers::empty(), Some("\r"))
    }

    /// An IME commit of `text` (what a CJK input method sends when a word is chosen).
    pub fn ime_commit(text: &str) -> iced::Event {
        iced::Event::InputMethod(iced::advanced::input_method::Event::Commit(text.to_owned()))
    }
}

#[cfg(test)]
mod tests;
