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

// The workspace API is complete before its consumers land, so parts of it
// are unused until then.
#![allow(
    dead_code,
    reason = "host API for window handling, the session layer and the remote display"
)]

mod content;
mod persist;
mod tab_fit;
mod tab_index;
mod tab_menu;
mod tab_scroll;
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
    TabSignal, TitleRule,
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
    /// The user closed tabs a script's run holds: nothing was closed. The host asks first and,
    /// when answered, closes with [`Workspace::perform_close`]. `held` names each held tab's
    /// script.
    CloseHeldRequested {
        request: CloseRequest,
        held: Vec<(TabId, String)>,
    },
}

/// A tab taken out of the workspace without being closed ([`Workspace::detach_tab`]).
pub struct DetachedTab(Tab);

impl DetachedTab {
    pub fn id(&self) -> TabId {
        self.0.id()
    }

    pub fn title(&self) -> &str {
        self.0.title()
    }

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
    Split(Pane, Axis),
    ToggleMaximize(Pane),
    Action(Action),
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
            tab_offsets: HashMap::new(),
            incoming_drop: false,
            outgoing_drop: None,
        }
    }

    /// Starts saving the layout to `config_dir` and loads what an earlier run saved, offering
    /// to restore it. Never fails: see the module docs.
    pub fn load_persisted(&mut self, config_dir: &Path) {
        match WorkspaceStore::open(config_dir) {
            Ok(store) => {
                let outcome = store.load();
                self.persistence.notice = outcome.notice;
                if let Some(layout) = outcome.layout {
                    self.persistence.saved = Some(layout.clone());
                    if layout.is_worth_restoring() {
                        self.persistence.offer = Some(layout);
                    }
                }
                self.persistence.store = Some(store);
            }
            Err(err) => {
                tracing::warn!(error = %err, "workspace layout cannot be stored");
                self.persistence.notice =
                    Some(strings::workspace_layout_unavailable(&err.to_string()));
            }
        }
    }

    /// The layout as it would be saved now.
    pub fn snapshot(&self) -> SavedLayout {
        SavedLayout::capture(&self.tiling)
    }

    /// Offers `layout` for restore like a layout loaded from disk, without saving this
    /// workspace: the host keeps it with the other windows.
    pub fn offer_restore(&mut self, layout: SavedLayout) {
        self.persistence.offer = Some(layout);
    }

    /// Whether a restore offer is waiting for the user's answer.
    pub fn has_restore_offer(&self) -> bool {
        self.persistence.offer.is_some()
    }

    // ---- Host API ----

    /// Opens a tab holding `terminal` in the focused tile and makes it active. `title`
    /// defaults to the session name; `session` is an opaque key stored with the tab.
    pub fn open_terminal(
        &mut self,
        title: impl Into<String>,
        session: Option<String>,
        terminal: Terminal,
    ) -> TabId {
        self.open_content(title, session, Content::Terminal(Box::new(terminal)))
    }

    /// Opens a tab with any [`Content`] in the focused tile.
    pub fn open_content(
        &mut self,
        title: impl Into<String>,
        session: Option<String>,
        content: Content,
    ) -> TabId {
        let pane = self.tiling.focus();
        let id = self.add_tab(pane, Tab::new(&self.tracker, title, session, content));
        self.persist();
        id
    }

    /// Closes a tab and drops its content. False if there is no such tab.
    pub fn close_tab(&mut self, id: TabId) -> bool {
        match self.tiling.remove_tab(id) {
            Some(tab) => {
                self.retire(tab);
                self.changed();
                true
            }
            None => false,
        }
    }

    /// Does what `request` asks, held tabs included.
    pub fn perform_close(&mut self, request: CloseRequest) {
        match request {
            CloseRequest::Tab(id) => {
                self.close_tab(id);
            }
            CloseRequest::Tabs(ids) => {
                for id in ids {
                    self.close_tab(id);
                }
            }
            CloseRequest::Tile(pane) => self.close_tile(pane),
            CloseRequest::All => self.close_all(),
        }
    }

    /// A close the user asked for: done at once, unless it takes tabs a script's run holds, in
    /// which case nothing closes and [`Event::CloseHeldRequested`] asks the host.
    fn close_asking(&mut self, request: CloseRequest) {
        let tabs: Vec<&Tab> = match &request {
            CloseRequest::Tab(id) => self.tiling.tabs().filter(|tab| tab.id() == *id).collect(),
            CloseRequest::Tabs(ids) => self
                .tiling
                .tabs()
                .filter(|tab| ids.contains(&tab.id()))
                .collect(),
            CloseRequest::Tile(pane) => self
                .tiling
                .tile(*pane)
                .map_or_else(Vec::new, |tile| tile.tabs().iter().collect()),
            CloseRequest::All => self.tiling.tabs().collect(),
        };
        let held: Vec<(TabId, String)> = tabs
            .into_iter()
            .filter_map(|tab| Some((tab.id(), tab.hold()?.script.clone())))
            .collect();
        if held.is_empty() {
            self.perform_close(request);
        } else {
            self.events
                .push(Event::CloseHeldRequested { request, held });
        }
    }

    /// Closes a tile and all its tabs. The last tile stays, emptied.
    pub fn close_tile(&mut self, pane: Pane) {
        let tabs = match self.tiling.close_pane(pane) {
            Some(mut tile) => tile.take_all(),
            None if self.tiling.len() == 1 => self
                .tiling
                .tile_mut(pane)
                .map(Tile::take_all)
                .unwrap_or_default(),
            None => Vec::new(),
        };
        for tab in tabs {
            self.retire(tab);
        }
        self.changed();
    }

    /// Closes every tab and leaves one empty tile.
    pub fn close_all(&mut self) {
        for tab in self.tiling.close_all() {
            self.retire(tab);
        }
        self.changed();
    }

    /// Closes every tab for good because the window is going away (app exit, mode switch),
    /// reporting [`Event::TabClosed`] for each. Unlike [`close_all`](Self::close_all) the saved
    /// layout is left as it was and saving stops, so the next launch can still offer it.
    pub fn shut_down(&mut self) {
        self.persistence.store = None;
        self.persistence.offer = None;
        for tab in self.tiling.close_all() {
            self.retire(tab);
        }
        self.drag = None;
    }

    /// Whether the window's keyboard input belongs to this workspace. False while a panel has
    /// focus (F6): the active terminal is unfocused, so keys typed into the panel never reach
    /// it. True gives focus back to the focused tile's active terminal.
    pub fn set_keyboard_focus(&mut self, keyboard: bool) {
        if self.keyboard != keyboard {
            self.keyboard = keyboard;
            self.settle();
        }
    }

    /// Whether keys typed in the window reach this workspace: no panel has focus and no modal
    /// dialog is open.
    pub fn has_keyboard_focus(&self) -> bool {
        self.keyboard && !self.modal
    }

    /// A modal dialog opened (`true`) or the last one closed (see the module docs, "Under a
    /// modal dialog"). Opening unfocuses every terminal and releases a remote display's
    /// keyboard; closing gives the focused tile's terminal the keyboard back unless a panel has
    /// it ([`set_keyboard_focus`](Self::set_keyboard_focus)). The tile focus is kept throughout.
    pub fn set_modal(&mut self, modal: bool) {
        if self.modal != modal {
            self.modal = modal;
            self.settle();
        }
    }

    /// The tab being dragged once it moved past the deadband, whether the pointer is outside the
    /// window, and where it was last reported (window coordinates).
    pub fn drag_state(&self) -> Option<(TabId, bool, Option<Point>)> {
        self.drag
            .as_ref()
            .filter(|drag| drag.is_active())
            .map(|drag| (drag.tab(), drag.is_outside(), drag.last_point()))
    }

    /// Outlines the workspace and says so in words while a tab dragged out of another window
    /// would move into this one. The host sets and clears it; the workspace cannot see that drag.
    pub fn set_incoming_drop(&mut self, incoming: bool) {
        self.incoming_drop = incoming;
    }

    pub fn incoming_drop(&self) -> bool {
        self.incoming_drop
    }

    /// Shows `label` while the tab dragged out of this window would land somewhere if released
    /// now, the words saying where; `None` shows nothing. Cleared when the drag ends.
    pub fn set_outgoing_drop(&mut self, label: Option<String>) {
        self.outgoing_drop = label;
    }

    pub fn outgoing_drop(&self) -> Option<&str> {
        self.outgoing_drop.as_deref()
    }

    /// Tells every remote display of this window, drawn or not, whether the window has focus (the
    /// host reads it from the window registry). A display that was hidden while the window's
    /// focus came back (an inactive tab, a reconnect panel) would otherwise miss it. The
    /// releases of what the displays hold go out as events. Returns how many displays it told.
    pub fn set_window_active(&mut self, active: bool) -> usize {
        let mut told = 0;
        for tab in self.tiling.tabs_mut() {
            let id = tab.id();
            let Some(display) = tab.content_mut().display_mut() else {
                continue;
            };
            told += 1;
            if let Some(event) = display.set_window_active(active) {
                self.events.push(Event::RemoteDisplay { tab: id, event });
            }
        }
        told
    }

    /// Whether `message` must not act while a modal is open: a shortcut, or what the user
    /// typed for a terminal (keys, an IME commit or preedit, a paste) that was published before
    /// the terminal lost focus. A key that races the dialog's appearance is dropped rather
    /// than sent to a session.
    fn blocked_by_modal(message: &Message) -> bool {
        match message {
            Message::Action(_) | Message::TabMenuKey(_) => true,
            Message::Terminal(message) => message.carries_user_input(),
            _ => false,
        }
    }

    /// The escape-sequence policy every terminal of this workspace is created with.
    pub fn escape_policy(&self) -> &SharedEscapePolicy {
        &self.escape_policy
    }

    /// The tile that has focus (it always exists).
    pub fn focused_pane(&self) -> Pane {
        self.tiling.focus()
    }

    /// Whether the tab `id` is in this workspace.
    pub fn contains_tab(&self, id: TabId) -> bool {
        self.tiling.find_tab(id).is_some()
    }

    /// Takes a tab out without closing it, for opening it in another window. No
    /// [`Event::TabClosed`] is reported: the session lives on.
    pub fn detach_tab(&mut self, id: TabId) -> Option<DetachedTab> {
        let tab = self.tiling.remove_tab(id)?;
        self.changed();
        Some(DetachedTab(tab))
    }

    /// Puts a detached tab into the focused tile.
    pub fn attach_tab(&mut self, detached: DetachedTab) -> TabId {
        let pane = self.tiling.focus();
        let id = self.add_tab(pane, detached.0);
        self.persist();
        id
    }

    /// The terminal of tab `id`, for feeding output.
    pub fn terminal_mut(&mut self, id: TabId) -> Option<&mut Terminal> {
        self.tiling.tab_mut(id)?.content_mut().terminal_mut()
    }

    /// Shows the window title the host of tab `id` set beside the tab's own title (`None` or
    /// empty clears it). It is cleaned on the way in and never saved with the layout.
    pub fn set_tab_host_title(&mut self, id: TabId, title: Option<String>) {
        if let Some(tab) = self.tiling.tab_mut(id) {
            tab.set_host_title(title.as_deref());
        }
    }

    /// Records the local monitors tab `id` is split over (empty: not split) and saves the
    /// layout when that changed.
    pub fn set_tab_split_monitors(&mut self, id: TabId, monitors: Vec<[i32; 4]>) {
        if let Some(tab) = self.tiling.tab_mut(id)
            && tab.split_monitors() != monitors
        {
            tab.set_split_monitors(monitors);
            self.persist();
        }
    }

    /// Sets what tab `id` shows as its text from now on (a session just connected). The tab's
    /// own title, the saved layout and every other use of the session name are unchanged.
    pub fn set_tab_title_rule(&mut self, id: TabId, rule: TitleRule) {
        if let Some(tab) = self.tiling.tab_mut(id) {
            tab.set_title_rule(rule);
        }
    }

    /// Binds tab `id` to the session key `session` and shows `title` as its name, keeping its
    /// content, then saves the layout with the new key. Returns whether the tab exists.
    pub fn rebind_tab_session(&mut self, id: TabId, session: String, title: &str) -> bool {
        let Some(tab) = self.tiling.tab_mut(id) else {
            return false;
        };
        tab.rebind(&self.tracker, session, title);
        self.persist();
        true
    }

    /// Marks tab `id` with the color of its session (`None` clears it). Returns whether the
    /// tab's color changed.
    pub fn set_tab_accent(&mut self, id: TabId, accent: Option<SessionAccent>) -> bool {
        match self.tiling.tab_mut(id) {
            Some(tab) if tab.accent() != accent => {
                tab.set_accent(accent);
                true
            }
            _ => false,
        }
    }

    /// Marks tab `id` as having rung the bell, unless it is the active tab of its tile.
    pub fn ring_bell(&mut self, id: TabId) {
        for (_, tile) in self.tiling.tiles_mut() {
            if tile.ring_bell(id) {
                break;
            }
        }
    }

    /// Marks tab `id` as having shown new output, unless it is the active tab of its tile.
    pub fn mark_changed(&mut self, id: TabId) {
        for (_, tile) in self.tiling.tiles_mut() {
            if tile.mark_changed(id) {
                break;
            }
        }
    }

    /// Gives every tab what `signal` reports about its session, for its status mark.
    pub fn set_tab_signals(&mut self, signal: impl Fn(TabId) -> TabSignal) {
        for tab in self.tiling.tabs_mut() {
            tab.set_signal(signal(tab.id()));
        }
    }

    /// The tab whose menu is open; the host answers with [`set_open_tab_menu`](Self::set_open_tab_menu).
    pub fn open_tab_menu(&self) -> Option<TabId> {
        self.tab_menu.tab()
    }

    /// Sets the windows the open tab menu can move its tab to (none open: nothing changes).
    pub fn set_open_tab_menu_move_targets(&mut self, targets: Vec<(window::Id, String)>) {
        self.tab_menu.set_move_targets(targets);
    }

    /// Sets which actions the open tab menu allows (none open: nothing changes). The bulk closes
    /// are the workspace's to decide: each is on when the tab's tile has a tab for it to close.
    pub fn set_open_tab_menu(&mut self, allowed: TabMenuState) {
        let Some(tab) = self.tab_menu.tab() else {
            return;
        };
        let order = self.tile_order(tab);
        let allowed = TabAction::BULK_CLOSE
            .into_iter()
            .fold(allowed, |state, action| {
                state.allowing(action, !action.bulk_close(&order, tab).is_empty())
            });
        self.tab_menu.set_allowed(allowed);
    }

    /// The tabs of the tile that holds `tab`, left to right; none if there is no such tab.
    pub(crate) fn tile_order(&self, tab: TabId) -> Vec<TabId> {
        self.tiling
            .find_tab(tab)
            .and_then(|(pane, _)| self.tiling.tile(pane))
            .map(|tile| tile.tabs().iter().map(Tab::id).collect())
            .unwrap_or_default()
    }

    /// Marks exactly the tabs in `members` as receiving lines from the send panel.
    pub fn set_broadcast_members(&mut self, members: &HashSet<TabId>) {
        for tab in self.tiling.tabs_mut() {
            tab.set_broadcast_member(members.contains(&tab.id()));
        }
    }

    /// The remote display of tab `id`.
    pub fn display_mut(&mut self, id: TabId) -> Option<&mut RemoteDisplay> {
        self.tiling.tab_mut(id)?.content_mut().display_mut()
    }

    /// Swaps the placeholder of restored tab `id` for `content`, keeping its tile, position and
    /// session key; false (and `content` is dropped) when there is no such tab or it is not a
    /// placeholder.
    pub fn replace_placeholder(&mut self, id: TabId, content: Content) -> bool {
        let replaced = self
            .tiling
            .tab_mut(id)
            .is_some_and(|tab| tab.replace_placeholder(content));
        self.changed();
        replaced
    }

    /// Puts a protocol's [`Chrome`] on remote display tab `id`; false (and the chrome is
    /// dropped) when there is no such tab or it shows no remote display.
    pub fn attach_chrome(&mut self, id: TabId, chrome: Box<dyn Chrome>) -> bool {
        let attached = self
            .tiling
            .tab_mut(id)
            .is_some_and(|tab| tab.set_chrome(chrome));
        self.changed();
        attached
    }

    /// The display and the chrome of remote display tab `id`, when its chrome is a `T`.
    pub fn display_tab_mut<T: Chrome>(
        &mut self,
        id: TabId,
    ) -> Option<(&mut RemoteDisplay, &mut T)> {
        self.tiling.tab_mut(id)?.display_tab_mut()
    }

    /// Gives every tab what `overlay` says to draw over its content.
    pub fn set_tab_overlays(&mut self, overlay: impl Fn(TabId) -> Option<SessionOverlay>) {
        for tab in self.tiling.tabs_mut() {
            tab.set_overlay(overlay(tab.id()));
        }
    }

    /// Gives every tab the script run that holds it, if any. A held tab takes no user input
    /// and never has keyboard focus; when the set of held tabs changed the lock follows at once,
    /// and a remote display's release of what it held joins [`Self::take_events`]. Returns
    /// whether that set changed.
    pub fn set_tab_holds(&mut self, hold: impl Fn(TabId) -> Option<ScriptHold>) -> bool {
        let mut changed = false;
        for tab in self.tiling.tabs_mut() {
            let next = hold(tab.id());
            changed |= next.is_some() != tab.hold().is_some();
            tab.set_hold(next);
        }
        if changed {
            self.settle();
        }
        changed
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

    pub fn tile_count(&self) -> usize {
        self.tiling.len()
    }

    /// Counts live tabs; see the module docs.
    pub fn live_tracker(&self) -> &LiveTracker {
        &self.tracker
    }

    /// Takes the events the host must act on.
    pub fn take_events(&mut self) -> Vec<Event> {
        std::mem::take(&mut self.events)
    }

    /// A problem with the saved layout to show the user, if there is one.
    pub fn notice(&self) -> Option<&str> {
        self.persistence.notice.as_deref()
    }

    // ---- Update ----

    pub fn update(&mut self, message: Message) -> Task<Message> {
        if self.modal && Self::blocked_by_modal(&message) {
            tracing::debug!("workspace input dropped: a modal dialog owns the keyboard");
            return Task::none();
        }
        // Terminal traffic (hover, sync) and drag tracking never change the layout.
        let layout_changed = !matches!(
            message,
            Message::Terminal(_)
                | Message::RemoteDisplay(_)
                | Message::PersistTick
                | Message::DragMoved(_)
                | Message::DragOver(_)
                | Message::DragLeave(_)
                | Message::TabBarWheel(..)
                | Message::TabBarScrolled(..)
                | Message::DragCursorEntered
                | Message::DragCursorLeft(_)
                | Message::Resized(_)
                | Message::Chrome(_)
                | Message::ConnectBar(_)
                | Message::TabMenu(..)
                | Message::TabMenuKey(_)
                | Message::TabMenuClose
                | Message::TabStripEntered
                | Message::Files(_)
                | Message::CancelHold(_)
        );
        // The debounce timer saves a divider move that is still unsaved.
        let debounce_elapsed = matches!(message, Message::PersistTick);
        let was_maximized = self.tiling.maximized().is_some();
        let mut task = Task::none();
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
            Message::NewTab(pane) => task = self.open_prompt(pane),
            Message::TabPressed(pane, id) => {
                self.prompt = None;
                self.tiling.set_focus(pane);
                if let Some(tile) = self.tiling.tile_mut(pane) {
                    tile.activate(id);
                }
                self.drag = Some(TabDrag::new(id));
            }
            Message::CloseTab(id) => self.close_asking(CloseRequest::Tab(id)),
            Message::CloseTile(pane) => self.close_asking(CloseRequest::Tile(pane)),
            Message::CloseAll => self.close_asking(CloseRequest::All),
            Message::Split(pane, axis) => self.split(pane, axis),
            Message::ToggleMaximize(pane) => self.tiling.toggle_maximize(pane),
            Message::Action(action) => task = self.act(action),
            Message::DragMoved(point) => {
                if let Some(drag) = &mut self.drag {
                    drag.moved(point);
                }
            }
            Message::DragOver(target) => {
                let entered = self.drag.as_mut().is_some_and(|drag| {
                    let before = drag.hover();
                    drag.hover_over(target);
                    drag.hover() != before
                });
                if entered {
                    task = self.reveal_slot(target);
                }
            }
            Message::TabBarWheel(pane, step) => task = TabScroll::nudge(pane, step),
            Message::TabBarScrolled(pane, offset) => {
                self.tab_offsets.insert(pane, offset);
            }
            Message::DragLeave(target) => {
                if let Some(drag) = &mut self.drag {
                    drag.hover_left(target);
                }
            }
            Message::DragCursorLeft(window) => {
                if let Some(drag) = &mut self.drag {
                    drag.cursor_left(window);
                }
            }
            Message::DragCursorEntered => {
                if let Some(drag) = &mut self.drag {
                    drag.cursor_entered();
                }
            }
            Message::DragReleased => self.finish_drag(),
            Message::DragCancelled => {
                self.drag = None;
                self.outgoing_drop = None;
            }
            Message::RestoreAccepted => self.restore(),
            Message::RestoreDismissed => self.persistence.offer = None,
            Message::PersistTick => self.persistence.resize_dirty = false,
            Message::RemoteDisplay(message) => task = self.route_display(message),
            Message::Chrome(message) => task = self.route_chrome(&message),
            Message::ConnectBar(message) => self.route_prompt(message),
            Message::TabMenu(tab, at) if self.contains_tab(tab) => self.tab_menu.open_at(tab, at),
            Message::TabMenuKey(tab) if self.contains_tab(tab) => {
                self.tab_menu.open_on_content(tab);
            }
            Message::TabMenu(..) | Message::TabMenuKey(_) => {}
            Message::TabMenuClose => task = self.tab_menu.close(),
            Message::TabStripEntered => {}
            Message::TabAction(tab, TabAction::Close) => {
                self.close_asking(CloseRequest::Tab(tab));
            }
            Message::TabAction(
                tab,
                action @ (TabAction::CloseRight | TabAction::CloseLeft | TabAction::CloseOthers),
            ) => {
                let ids = action.bulk_close(&self.tile_order(tab), tab);
                self.close_asking(CloseRequest::Tabs(ids));
            }
            Message::TabAction(tab, action) => self.events.push(Event::TabAction { tab, action }),
            Message::Files(message) => task = self.route_files(message),
            Message::CancelHold(tab) => self.events.push(Event::CancelHold { tab }),
            Message::FailureDetail(tab, report) => {
                self.events.push(Event::FailureDetail { tab, report });
            }
            Message::OpenSettings(row) => self.events.push(Event::OpenSettings(row)),
        }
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

    /// Scrolls the tab bar of every tile that was scrolled before it was hidden by a maximized
    /// tile back to where it was, as a bar shown again starts at its left end.
    fn restore_tab_offsets(&self) -> Task<Message> {
        Task::batch(
            self.tab_offsets
                .iter()
                .filter(|(_, offset)| **offset > 0.0)
                .map(|(pane, offset)| TabScroll::restore(*pane, *offset)),
        )
    }

    /// Scrolls the tab bar of every tile whose active tab changed (by a click, a shortcut, a
    /// drop, a host opening or closing a tab) to show that tab.
    fn reveal_active(&mut self) -> Task<Message> {
        let reveals: Vec<_> = self
            .tiling
            .tiles_mut()
            .filter_map(|(pane, tile)| {
                tile.take_unrevealed()
                    .map(|tab| TabScroll::reveal(pane, tab))
            })
            .collect();
        Task::batch(reveals)
    }

    /// Scrolls the tab bar so the tab slot a dragged tab entered is whole in view, which
    /// uncovers the next slot to move on to.
    fn reveal_slot(&self, target: DropTarget) -> Task<Message> {
        let DropTarget::Tab { tile, index } = target else {
            return Task::none();
        };
        self.tiling
            .tile(tile)
            .and_then(|tile| tile.tabs().get(index))
            .map_or_else(Task::none, |tab| TabScroll::reveal(tile, tab.id()))
    }

    /// [`settle`](Self::settle), then save the layout: for changes made through the host API.
    fn changed(&mut self) {
        self.settle();
        self.persist();
    }

    /// Keeps derived state valid after any change: a drag that refers to something that
    /// no longer exists ends, and terminals learn whether they have focus.
    fn settle(&mut self) {
        self.tab_offsets
            .retain(|pane, _| self.tiling.tile(*pane).is_some());
        if self
            .drag
            .as_ref()
            .is_some_and(|drag| self.tiling.find_tab(drag.tab()).is_none())
        {
            self.drag = None;
        }
        if self
            .tab_menu
            .tab()
            .is_some_and(|tab| self.tiling.find_tab(tab).is_none())
        {
            self.tab_menu.forget();
        }
        let focus = self.tiling.focus();
        // The prompt belongs to the focused tile; a tile that lost focus (or is gone) drops it.
        if self
            .prompt
            .as_ref()
            .is_some_and(|prompt| prompt.pane != focus)
        {
            self.prompt = None;
        }
        let prompting = self.prompt.is_some();
        let keyboard = self.has_keyboard_focus();
        let mut released = Vec::new();
        for (pane, tile) in self.tiling.tiles_mut() {
            let active = tile.active_index();
            for (index, tab) in tile.tabs_mut().iter_mut().enumerate() {
                // The prompt covers the focused tile's tab, which must not take keys under it;
                // a tab a script's run holds takes none at all.
                let held = tab.hold().is_some();
                let focused = keyboard && !prompting && !held && pane == focus && index == active;
                let id = tab.id();
                // Locked before focus moves, so a held terminal reports no focus change.
                if let Some(event) = tab.sync_hold_lock() {
                    tracing::debug!(tab = ?id, "remote display suspended: a script holds the tab");
                    released.push(Event::RemoteDisplay { tab: id, event });
                }
                match tab.content_mut() {
                    Content::Terminal(terminal) => {
                        terminal.set_focused(focused);
                        terminal.set_modal(self.modal);
                    }
                    // A display only takes the keyboard by a click or its claim chord; it
                    // loses it with its tile (so a terminal never types along with it).
                    Content::RemoteDisplay(display) if !focused => {
                        if display.keyboard_state().focused {
                            let reason = if self.modal {
                                "modal"
                            } else if !self.keyboard {
                                "panel"
                            } else if prompting && pane == focus && index == active {
                                "prompt"
                            } else if pane != focus {
                                "other tile"
                            } else {
                                "inactive tab"
                            };
                            tracing::debug!(tab = ?id, reason, "remote display keyboard released");
                        }
                        if let Some(event) = display.release_keyboard() {
                            released.push(Event::RemoteDisplay { tab: id, event });
                        }
                    }
                    Content::RemoteDisplay(_) | Content::Placeholder { .. } | Content::Files(_) => {
                    }
                }
            }
        }
        self.events.extend(released);
        Terminal::hand_over_ime(
            self.tiling
                .tabs_mut()
                .filter_map(|tab| tab.content_mut().terminal_mut()),
        );
    }

    /// Hands a display widget message to its display. A click into a display focuses its
    /// tile first (the widget captures the click, so the tile would not see it). The task is
    /// the tab chrome's reaction to the display taking the keyboard.
    fn route_display(&mut self, message: remote_display::Message) -> Task<Message> {
        let id = message.id();
        let Some(tab) = self
            .tiling
            .tabs()
            .find(|tab| tab.content().display().is_some_and(|d| d.id() == id))
            .map(Tab::id)
        else {
            return Task::none();
        };
        if message.claims_keyboard()
            && let Some((pane, _)) = self.tiling.find_tab(tab)
        {
            // The host takes the keyboard from a focused panel for this click
            // (`Message::claims_keyboard`); taking it here keeps `settle` from undoing it.
            self.keyboard = true;
            self.tiling.set_focus(pane);
            if let Some(tile) = self.tiling.tile_mut(pane) {
                tile.activate(tab);
            }
        }
        let Some(target) = self.tiling.tab_mut(tab) else {
            return Task::none();
        };
        let (event, gained) = match target.content_mut().display_mut() {
            Some(display) => {
                let had_keyboard = display.has_keyboard();
                let event = display.update(message);
                (event, !had_keyboard && display.has_keyboard())
            }
            None => (None, false),
        };
        let task = match target.chrome_mut() {
            Some(chrome) if gained => chrome.keyboard_gained(),
            _ => Task::none(),
        };
        if let Some(event) = event {
            self.events.push(Event::RemoteDisplay { tab, event });
        }
        if gained {
            self.events.push(Event::KeyboardGained { tab });
        }
        task
    }

    /// Hands a file-manager tab's message to that tab. Working in it focuses its tile; the
    /// status line's Reconnect goes to the host like the tab menu's.
    fn route_files(&mut self, message: TabMessage) -> Task<Message> {
        let id = message.tab();
        let Some(tab) = self
            .tiling
            .tabs()
            .find(|tab| tab.content().files().is_some_and(|files| files.id() == id))
            .map(Tab::id)
        else {
            return Task::none();
        };
        if message.is_reconnect() {
            self.events.push(Event::TabAction {
                tab,
                action: TabAction::Reconnect,
            });
            return Task::none();
        }
        if let Some(report) = message.failure_report() {
            self.events.push(Event::FailureDetail {
                tab,
                report: report.clone(),
            });
            return Task::none();
        }
        if let Some(request) = message.view_request() {
            self.events.push(Event::ViewFile(request));
            return Task::none();
        }
        if message.claims_keyboard()
            && let Some((pane, _)) = self.tiling.find_tab(tab)
        {
            // The host takes the keyboard from a focused panel for this (`claims_keyboard`).
            self.keyboard = true;
            self.tiling.set_focus(pane);
        }
        let resized = message.resize_finished();
        let task = self
            .files_mut(tab)
            .map_or_else(Task::none, |files| files.update(message))
            .map(Message::Files);
        if resized && let Some(files) = self.files(tab) {
            self.events.push(Event::FilesResized(files.splits().get()));
        }
        task
    }

    /// The file-manager tab `id`.
    pub fn files_mut(&mut self, id: TabId) -> Option<&mut FilesTab> {
        self.tiling.tab_mut(id)?.content_mut().files_mut()
    }

    /// The file-manager tab `id`.
    pub fn files(&self, id: TabId) -> Option<&FilesTab> {
        self.tiling
            .tabs()
            .find(|tab| tab.id() == id)?
            .content()
            .files()
    }

    /// Hands a message of a tab's chrome to that chrome.
    fn route_chrome(&mut self, message: &ChromeMessage) -> Task<Message> {
        let id = message.display();
        self.tiling
            .tabs_mut()
            .find(|tab| tab.content().display().is_some_and(|d| d.id() == id))
            .and_then(Tab::chrome_mut)
            .map_or_else(Task::none, |chrome| chrome.update(message))
    }

    fn add_tab(&mut self, pane: Pane, tab: Tab) -> TabId {
        let id = tab.id();
        match self.tiling.tile_mut(pane) {
            Some(tile) => tile.push(tab),
            None => {
                // The tile vanished: use the focused one, which always exists.
                let focus = self.tiling.focus();
                if let Some(tile) = self.tiling.tile_mut(focus) {
                    tile.push(tab);
                }
            }
        }
        self.settle();
        id
    }

    /// Shows the connect prompt in tile `pane`, which takes focus, and focuses its input. A
    /// prompt already open there keeps what was typed.
    fn open_prompt<T: Send + 'static>(&mut self, pane: Pane) -> Task<T> {
        self.tiling.set_focus(pane);
        let pane = self.tiling.focus();
        let prompt = match self.prompt.take() {
            Some(prompt) if prompt.pane == pane => prompt,
            _ => Prompt {
                pane,
                bar: ConnectBar::new(PROMPT_INPUT_ID),
            },
        };
        let prompt = self.prompt.insert(prompt);
        prompt.bar.set_local_shells(self.local_shells);
        let task = prompt.bar.focus();
        self.settle();
        task
    }

    /// Hands a message to the connect prompt; a pick or an entered host closes it and asks the
    /// host for the connection, with the prompt's tile focused.
    fn route_prompt(&mut self, message: connect_bar::Message) {
        let Some(prompt) = &mut self.prompt else {
            return;
        };
        let event = match prompt.bar.update(message) {
            // The tile's bar has no resize handle.
            connect_bar::Outcome::None | connect_bar::Outcome::Resized => return,
            connect_bar::Outcome::Closed => None,
            connect_bar::Outcome::OpenSession(id) => Some(Event::OpenSession(id)),
            connect_bar::Outcome::Connect(request) => Some(Event::ConnectRequested(request)),
        };
        let pane = prompt.pane;
        self.prompt = None;
        self.tiling.set_focus(pane);
        self.events.extend(event);
    }

    /// Opens the connect prompt in the focused tile (Ctrl+Shift+T, or the connect bar chord in
    /// a window without a toolbar) and returns the task that focuses its input.
    pub fn open_connect_prompt<T: Send + 'static>(&mut self) -> Task<T> {
        self.open_prompt(self.tiling.focus())
    }

    /// Whether the connect prompt opens a local shell for bare `localhost` (the administrator
    /// allows local shells); an open prompt follows.
    pub fn set_local_shells(&mut self, allowed: bool) {
        self.local_shells = allowed;
        if let Some(prompt) = &mut self.prompt {
            prompt.bar.set_local_shells(allowed);
        }
    }

    /// The search typed into the connect prompt that the host has not answered yet.
    pub fn take_prompt_query(&mut self) -> Option<String> {
        self.prompt.as_mut()?.bar.take_query()
    }

    /// The host's answer to [`take_prompt_query`](Self::take_prompt_query).
    pub fn set_prompt_matches(&mut self, matches: Vec<ConnectMatch>) {
        if let Some(prompt) = &mut self.prompt {
            prompt.bar.set_matches(matches);
        }
    }

    /// The tile showing the connect prompt, if one is open.
    pub fn prompt_pane(&self) -> Option<Pane> {
        self.prompt.as_ref().map(|prompt| prompt.pane)
    }

    /// Whether keyboard focus is in the connect prompt.
    pub fn prompt_has_focus(&self) -> bool {
        self.prompt
            .as_ref()
            .is_some_and(|prompt| prompt.bar.is_focused())
    }

    #[cfg(any(test, debug_assertions))]
    fn open_new_terminal(&mut self, pane: Pane) -> TabId {
        self.tabs_opened += 1;
        let title = strings::workspace_tab_title(self.tabs_opened);
        let terminal = Terminal::interim(self.escape_policy.clone());
        let tab = Tab::new(
            &self.tracker,
            title,
            None,
            Content::Terminal(Box::new(terminal)),
        );
        self.add_tab(pane, tab)
    }

    /// Reports a tab as closed and drops it.
    fn retire(&mut self, tab: Tab) {
        self.events.push(Event::TabClosed {
            tab: tab.id(),
            session: tab.session().map(str::to_owned),
        });
        drop(tab);
    }

    fn split(&mut self, pane: Pane, axis: Axis) {
        self.tiling.split(pane, axis);
    }

    fn route_terminal(&mut self, message: terminal::Message) {
        let id = message.id();
        let Some(tab) = self
            .tiling
            .tabs_mut()
            .find(|tab| tab.content().terminal().is_some_and(|t| t.id() == id))
        else {
            return;
        };
        let tab_id = tab.id();
        // A held tab's terminal drops the key instead: the run decides about its session.
        if message.is_plain_enter() && tab.connection() == ConnState::Down && tab.hold().is_none() {
            self.events.push(Event::ReconnectRequested { tab: tab_id });
            return;
        }
        let event = tab
            .content_mut()
            .terminal_mut()
            .and_then(|terminal| terminal.update(message));
        match event {
            Some(terminal::Event::Resized { rows, cols }) => {
                self.events.push(Event::TerminalResized {
                    tab: tab_id,
                    rows,
                    cols,
                });
            }
            Some(terminal::Event::Zoomed(size)) => {
                self.events
                    .push(Event::TerminalZoomed { tab: tab_id, size });
            }
            None => {}
        }
    }

    fn act(&mut self, action: Action) -> Task<Message> {
        let focus = self.tiling.focus();
        match action {
            Action::NewTab => return self.open_prompt(focus),
            Action::CloseTab => {
                if let Some(id) = self
                    .tiling
                    .focused_tile()
                    .and_then(Tile::active_tab)
                    .map(Tab::id)
                {
                    self.close_asking(CloseRequest::Tab(id));
                }
            }
            Action::NextTab | Action::PreviousTab => {
                let delta = if action == Action::NextTab { 1 } else { -1 };
                if let Some(tile) = self.tiling.focused_tile_mut() {
                    tile.cycle(delta);
                }
            }
            Action::Focus(direction) => {
                self.tiling.focus_direction(direction);
            }
            Action::Split(axis) => self.split(focus, axis),
            Action::ToggleMaximize => self.tiling.toggle_maximize(focus),
            Action::DisplayKeyboard => return self.toggle_display_keyboard(),
        }
        Task::none()
    }

    /// The claim path of [`Action::DisplayKeyboard`]: the focused tile's display takes the
    /// keyboard through the same routing as a click (so the tab's chrome is told), or releases
    /// it, reporting the keys it lets go of like a tile change does.
    fn toggle_display_keyboard(&mut self) -> Task<Message> {
        let Some((tab, display)) = self
            .tiling
            .focused_tile()
            .and_then(Tile::active_tab)
            .and_then(|tab| Some((tab.id(), tab.content().display()?)))
        else {
            tracing::debug!("display keyboard chord: the focused tile has no remote display");
            return Task::none();
        };
        if display.has_keyboard() {
            let event = self
                .tiling
                .tab_mut(tab)
                .and_then(|tab| tab.content_mut().display_mut())
                .and_then(RemoteDisplay::release_keyboard);
            if let Some(event) = event {
                self.events.push(Event::RemoteDisplay { tab, event });
            }
            return Task::none();
        }
        // The chord's modifiers (Ctrl+Shift) stay local: Windows reads a Ctrl+Shift press and
        // release as its input language switch. The first modifier report re-syncs the rest.
        let claim = display.chord_claim_message(transitus_display::Modifiers::default());
        let task = self.route_display(claim);
        if let Some(state) = self
            .tiling
            .tabs()
            .find(|candidate| candidate.id() == tab)
            .and_then(|tab| tab.content().display())
            .filter(|display| !display.has_keyboard())
            .map(RemoteDisplay::keyboard_state)
        {
            tracing::info!(
                ?tab,
                ?state,
                modal = self.modal,
                keyboard = self.keyboard,
                "display keyboard claim refused"
            );
        }
        task
    }

    fn finish_drag(&mut self) {
        self.outgoing_drop = None;
        let Some(drag) = self.drag.take() else {
            return;
        };
        let tab = drag.tab();
        match drag.finish() {
            DragOutcome::Click | DragOutcome::Cancelled => {}
            DragOutcome::Dropped(target) => {
                self.tiling.place_tab(tab, target);
            }
            DragOutcome::DraggedOut(window, at) => {
                self.events.push(Event::TabDraggedOut { tab, window, at });
            }
        }
    }

    /// Replaces the open tabs with the offered saved layout.
    fn restore(&mut self) {
        let Some(layout) = self.persistence.offer.take() else {
            return;
        };
        for tab in self.tiling.close_all() {
            self.retire(tab);
        }
        let (tracker, policy) = (self.tracker.clone(), self.escape_policy.clone());
        let mut opened = self.tabs_opened;
        self.tiling = layout.into_tiling(&mut |saved: &SavedTab| {
            opened += 1;
            restored_tab(&tracker, &policy, saved, opened)
        });
        self.tabs_opened = opened;
        self.drag = None;
        self.events.push(Event::LayoutRestored);
    }

    /// Writes the layout if it changed. Paused while a restore offer is open or a tab is being
    /// dragged. A failed save is reported and retried on the next change.
    fn persist(&mut self) {
        self.persist_layout(false);
    }

    /// Writes the layout now even if it looks unchanged, for a close that cannot wait for the
    /// usual save. The pause of a restore offer or a drag still holds.
    pub fn persist_now(&mut self) {
        self.persist_layout(true);
    }

    fn persist_layout(&mut self, force: bool) {
        if self.persistence.offer.is_some() || self.drag.as_ref().is_some_and(TabDrag::is_active) {
            return;
        }
        let Some(store) = &self.persistence.store else {
            return;
        };
        let snapshot = SavedLayout::capture(&self.tiling);
        if !force && self.persistence.saved.as_ref() == Some(&snapshot) {
            return;
        }
        match store.save(&snapshot) {
            Ok(()) => {
                self.persistence.saved = Some(snapshot);
                self.persistence.notice = None;
            }
            Err(err) => {
                tracing::error!(error = %err, "workspace layout could not be saved");
                self.persistence.notice =
                    Some(strings::workspace_layout_save_failed(&err.to_string()));
            }
        }
    }

    // ---- View ----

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

    // ---- Subscription ----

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
mod tests {
    use iced::keyboard::key::{self, Named};
    use iced::keyboard::{Location, Modifiers};
    use transitus_term::security_gate::EscapePolicy;

    use super::tabs::DropZone;
    use super::*;

    fn policy() -> SharedEscapePolicy {
        SharedEscapePolicy::new(EscapePolicy::default())
    }

    /// A workspace with no tabs and no pending events, whatever the environment asks for.
    fn empty() -> Workspace {
        let mut workspace = Workspace::new(policy());
        workspace.close_all();
        workspace.take_events();
        workspace
    }

    fn placeholder() -> Content {
        Content::Placeholder { kind: "x".into() }
    }

    #[test]
    fn a_saved_files_tab_restores_as_a_placeholder_with_its_kind_and_key() {
        let saved = SavedTab {
            title: "files".into(),
            kind: content::KIND_FILES.into(),
            session: Some("quick:sftp:h:22".into()),
            split_monitors: Vec::new(),
        };
        let tab = restored_tab(&LiveTracker::default(), &policy(), &saved, 1);
        assert!(
            matches!(tab.content(), Content::Placeholder { kind } if kind == content::KIND_FILES)
        );
        assert_eq!(tab.kind(), content::KIND_FILES, "saved again as it was");
        assert_eq!(tab.session(), Some("quick:sftp:h:22"));
    }

    fn open(workspace: &mut Workspace, title: &str) -> TabId {
        workspace.open_content(title, None, placeholder())
    }

    fn titles(workspace: &Workspace) -> Vec<Vec<String>> {
        workspace
            .tiling
            .tiles()
            .map(|(_, tile)| tile.tabs().iter().map(|t| t.title().to_owned()).collect())
            .collect()
    }

    fn send(workspace: &mut Workspace, message: Message) {
        let _ = workspace.update(message);
    }

    fn closed(events: &[Event]) -> usize {
        events
            .iter()
            .filter(|event| matches!(event, Event::TabClosed { .. }))
            .count()
    }

    fn tab_of(workspace: &Workspace, id: TabId) -> &Tab {
        workspace.tabs().find(|tab| tab.id() == id).expect("a tab")
    }

    #[test]
    fn a_host_title_is_set_cleaned_and_cleared_on_its_tab() {
        let mut workspace = empty();
        let tab = open(&mut workspace, "router");

        workspace.set_tab_host_title(tab, Some("\x1b]0;\x07user@host".to_owned()));
        assert_eq!(tab_of(&workspace, tab).host_title(), Some("]0;user@host"));
        assert_eq!(tab_of(&workspace, tab).title(), "router");

        workspace.set_tab_host_title(tab, Some("z".repeat(500)));
        let shown = tab_of(&workspace, tab).host_title().map(str::len);
        assert_eq!(shown, Some(content::MAX_HOST_TITLE_CHARS));

        workspace.set_tab_host_title(tab, None);
        assert_eq!(tab_of(&workspace, tab).host_title(), None);
        workspace.set_tab_host_title(TabId::test(u64::MAX), Some("none".to_owned()));
    }

    fn host_rule(session: &str) -> TitleRule {
        use transitus_core::tab_title::{TabTitle, TabTitleMode, TitleContext};

        let host = TabTitle {
            mode: TabTitleMode::Host,
            template: String::new(),
        };
        let context = TitleContext {
            session: session.to_owned(),
            ..TitleContext::default()
        };
        TitleRule::new(&host, &TabTitle::default(), context)
    }

    #[test]
    fn a_title_rule_changes_the_label_and_never_the_title_or_the_saved_layout() {
        let mut workspace = empty();
        let tab = open(&mut workspace, "router");
        workspace.set_tab_title_rule(tab, host_rule("router"));
        workspace.set_tab_host_title(tab, Some("admin@router:~".to_owned()));

        assert_eq!(tab_of(&workspace, tab).label_parts().main, "admin@router:~");
        assert_eq!(tab_of(&workspace, tab).title(), "router");
        let saved = format!("{:?}", SavedLayout::capture(&workspace.tiling));
        assert!(saved.contains("router"), "{saved}");
        assert!(!saved.contains("admin@router"), "{saved}");

        workspace.set_tab_title_rule(TabId::test(u64::MAX), host_rule("none"));
        assert_eq!(workspace.tabs().count(), 1, "a missing tab is a no-op");
    }

    /// Sends `event` with the pointer at every spot of a sweep over the top of the window, where
    /// the tab bar is, and returns the first published message `wanted` accepts.
    fn pointer_on_bar(
        workspace: &Workspace,
        event: iced::Event,
        wanted: impl Fn(&Message) -> bool,
    ) -> Option<Message> {
        use crate::dialogs::keys::harness::Ui;

        let mut ui = Ui::new(workspace.view(TerminalTheme::default()));
        for y in (0..44).step_by(3) {
            for x in (0..900).step_by(8) {
                let at = Point::new(x as f32, y as f32);
                if let Some(found) = ui
                    .send(std::slice::from_ref(&event), Some(at))
                    .into_iter()
                    .find(&wanted)
                {
                    return Some(found);
                }
            }
        }
        None
    }

    fn button_press(button: mouse::Button) -> iced::Event {
        iced::Event::Mouse(mouse::Event::ButtonPressed(button))
    }

    #[test]
    fn a_right_press_on_any_tab_opens_its_menu_and_starts_no_drag() {
        let mut workspace = empty();
        let (first, second) = (open(&mut workspace, "a"), open(&mut workspace, "b"));
        assert_eq!(workspace_active(&workspace), Some(second));

        let press = pointer_on_bar(
            &workspace,
            button_press(mouse::Button::Right),
            |m| matches!(m, Message::TabMenu(tab, _) if *tab == first),
        )
        .expect("a right press on the first tab asks for its menu");
        send(&mut workspace, press);

        assert_eq!(workspace.open_tab_menu(), Some(first));
        assert!(workspace.drag.is_none(), "a right press is not a drag");
        assert_eq!(workspace_active(&workspace), Some(second), "no tab switch");
    }

    fn workspace_active(workspace: &Workspace) -> Option<TabId> {
        workspace.active_tab().map(Tab::id)
    }

    #[test]
    fn a_left_press_still_starts_a_drag_and_a_middle_press_still_closes() {
        let mut workspace = empty();
        let (first, _second) = (open(&mut workspace, "a"), open(&mut workspace, "b"));

        let left = pointer_on_bar(
            &workspace,
            button_press(mouse::Button::Left),
            |m| matches!(m, Message::TabPressed(_, tab) if *tab == first),
        )
        .expect("a left press on the first tab");
        send(&mut workspace, left);
        assert!(workspace.drag.is_some());
        assert_eq!(workspace.open_tab_menu(), None, "no menu from a left press");

        let middle = pointer_on_bar(
            &workspace,
            button_press(mouse::Button::Middle),
            |m| matches!(m, Message::CloseTab(tab) if *tab == first),
        )
        .expect("a middle press on the first tab");
        send(&mut workspace, middle);
        assert!(!workspace.contains_tab(first));
    }

    #[test]
    fn a_menu_choice_is_reported_to_the_host_except_close_which_closes_the_tab() {
        let mut workspace = empty();
        let (first, second) = (open(&mut workspace, "a"), open(&mut workspace, "b"));

        send(
            &mut workspace,
            Message::TabAction(first, TabAction::Disconnect),
        );
        assert_eq!(
            workspace.take_events(),
            [Event::TabAction {
                tab: first,
                action: TabAction::Disconnect
            }]
        );

        send(&mut workspace, Message::TabAction(first, TabAction::Close));
        let events = workspace.take_events();
        assert_eq!(closed(&events), 1, "{events:?}");
        assert!(
            !events
                .iter()
                .any(|event| matches!(event, Event::TabAction { .. })),
            "Close is the workspace's own"
        );
        assert!(!workspace.contains_tab(first));
        assert!(workspace.contains_tab(second));
    }

    /// Whether the open menu of `tab` offers Close tabs to the right, to the left and Close
    /// other tabs, after the host answered with a state that allows nothing else.
    fn bulk_closes_offered(workspace: &mut Workspace, tab: TabId) -> [bool; 3] {
        use crate::widgets::annotated::probe::collect;
        use crate::widgets::context_menu::{MenuNode, context_menu};

        send(workspace, Message::TabMenu(tab, Point::ORIGIN));
        workspace.set_open_tab_menu(TabMenuState::default());
        let view = context_menu(
            iced::widget::text("tab"),
            workspace.tab_menu.entries(tab),
            workspace.tab_menu.state_for(tab),
        );
        let enabled: Vec<bool> = collect::<MenuNode, Message>(view.into())
            .into_iter()
            .filter_map(|node| match node {
                MenuNode::Item { enabled, .. } => Some(enabled),
                MenuNode::Menu { .. } => None,
            })
            .collect();
        send(workspace, Message::TabMenuClose);
        enabled[enabled.len() - 3..]
            .try_into()
            .expect("three items")
    }

    #[test]
    fn open_settings_is_offered_only_when_a_user_setting_refused_the_connection() {
        use transitus_proto::restriction::{RestrictedSetting, Restriction};

        use crate::widgets::failure_panel::{FailureReason, FailureReport, OPEN_SETTINGS_ID};

        fn view(workspace: &Workspace) -> Element<'_, Message> {
            workspace.view(TerminalTheme::default())
        }
        let mut workspace = empty();
        let _tab = open(&mut workspace, "a");
        let failed = |restriction: Option<Restriction>| {
            let report = FailureReport::new(FailureReason::ConnectFailed, "no common algorithm");
            let report = match restriction {
                Some(restriction) => report.with_restriction(restriction),
                None => report,
            };
            move |_: TabId| Some(SessionOverlay::Failed(report.clone()))
        };
        let shows_button = |workspace: &Workspace| {
            crate::credential_origin::probe::texts(view(workspace))
                .contains(&strings::FAILURE_OPEN_SETTINGS.to_owned())
        };

        let legacy = RestrictedSetting::LegacyHostKeys;
        workspace.set_tab_overlays(failed(Some(Restriction::user(legacy))));
        assert!(shows_button(&workspace));
        let pressed = {
            let mut ui = Ui::new(view(&workspace));
            ui.focus(OPEN_SETTINGS_ID);
            ui.tap(Named::Enter)
        };
        for message in pressed {
            send(&mut workspace, message);
        }
        assert_eq!(
            workspace.take_events(),
            [Event::OpenSettings(RowId::HostKeyLegacy)]
        );

        workspace.set_tab_overlays(failed(Some(Restriction::admin(legacy))));
        assert!(!shows_button(&workspace), "the administrator's value");
        workspace.set_tab_overlays(failed(None));
        assert!(!shows_button(&workspace), "no setting behind it");
    }

    #[test]
    fn a_tab_shows_its_session_overlay_and_the_failure_panel_reaches_the_host() {
        use crate::widgets::connecting::{ConnectClock, probe as connecting};
        use crate::widgets::failure_panel::{
            FailureReason, FailureReport, RETRY_ID, SHOW_DETAIL_ID, probe as failures,
        };

        fn view(workspace: &Workspace) -> Element<'_, Message> {
            workspace.view(TerminalTheme::default())
        }
        let mut workspace = empty();
        let tab = open(&mut workspace, "a");
        assert!(connecting::connecting(view(&workspace)).is_empty());

        let clock = ConnectClock::start(std::time::Instant::now(), Some(Duration::from_secs(20)));
        workspace.set_tab_overlays(|_| {
            Some(SessionOverlay::Connecting {
                clock: Some(clock.clone()),
                reconnecting: false,
            })
        });
        let shown = connecting::connecting(view(&workspace));
        assert_eq!(shown.len(), 1);
        assert_eq!(shown[0].heading, strings::CONNECT_CONNECTING);
        assert!(
            shown[0]
                .elapsed
                .as_deref()
                .is_some_and(|label| label.ends_with(" / 20s"))
        );

        let report = FailureReport::new(FailureReason::ConnectFailed, "refused")
            .with_short("The server refused the connection");
        workspace.set_tab_overlays(|_| Some(SessionOverlay::Failed(report.clone())));
        assert!(connecting::connecting(view(&workspace)).is_empty());
        assert_eq!(
            failures::reports(view(&workspace)),
            std::slice::from_ref(&report)
        );
        let shown = crate::credential_origin::probe::texts(view(&workspace));
        assert!(
            shown.contains(&"The server refused the connection".to_owned()),
            "{shown:?}"
        );
        assert!(!shown.contains(&"refused".to_owned()), "{shown:?}");

        let mut pressed = Vec::new();
        {
            let mut ui = Ui::new(view(&workspace));
            for id in [RETRY_ID, SHOW_DETAIL_ID] {
                ui.focus(id);
                pressed.extend(ui.tap(Named::Enter));
            }
        }
        for message in pressed {
            send(&mut workspace, message);
        }
        assert_eq!(
            workspace.take_events(),
            [
                Event::TabAction {
                    tab,
                    action: TabAction::Reconnect
                },
                Event::FailureDetail { tab, report }
            ]
        );

        workspace.set_tab_overlays(|_| None);
        assert!(failures::reports(view(&workspace)).is_empty());
    }

    #[test]
    fn the_bulk_closes_are_offered_only_where_the_tile_has_a_tab_for_them() {
        let mut workspace = empty();
        let only = open(&mut workspace, "only");
        assert_eq!(
            bulk_closes_offered(&mut workspace, only),
            [false, false, false],
            "the only tab"
        );

        let (second, third) = (open(&mut workspace, "b"), open(&mut workspace, "c"));

        assert_eq!(
            bulk_closes_offered(&mut workspace, only),
            [true, false, true],
            "the first tab"
        );
        assert_eq!(
            bulk_closes_offered(&mut workspace, second),
            [true, true, true],
            "a middle tab"
        );
        assert_eq!(
            bulk_closes_offered(&mut workspace, third),
            [false, true, true],
            "the last tab"
        );
    }

    #[test]
    fn a_bulk_close_closes_the_tabs_of_its_tile_on_that_side_and_reports_each_once() {
        let cases = [
            (TabAction::CloseRight, vec!["a", "b"]),
            (TabAction::CloseLeft, vec!["b", "c", "d"]),
            (TabAction::CloseOthers, vec!["b"]),
        ];
        for (action, remaining) in cases {
            let mut workspace = empty();
            let tabs: Vec<TabId> = ["a", "b", "c", "d"]
                .into_iter()
                .map(|title| open(&mut workspace, title))
                .collect();
            let pane = workspace.focused_pane();
            send(&mut workspace, Message::Split(pane, Axis::Vertical));
            let elsewhere = open(&mut workspace, "elsewhere");
            workspace.take_events();

            send(&mut workspace, Message::TabAction(tabs[1], action));

            assert_eq!(
                titles(&workspace),
                [
                    remaining
                        .iter()
                        .map(|t| (*t).to_owned())
                        .collect::<Vec<_>>(),
                    vec!["elsewhere".to_owned()]
                ],
                "{action:?}"
            );
            let events = workspace.take_events();
            let mut closed_ids: Vec<TabId> = events
                .iter()
                .filter_map(|event| match event {
                    Event::TabClosed { tab, .. } => Some(*tab),
                    _ => None,
                })
                .collect();
            closed_ids.sort();
            let mut gone: Vec<TabId> = tabs
                .iter()
                .copied()
                .filter(|tab| !workspace.contains_tab(*tab))
                .collect();
            gone.sort();
            assert_eq!(closed_ids, gone, "{action:?}: one TabClosed per closed tab");
            assert!(
                !events
                    .iter()
                    .any(|event| matches!(event, Event::TabAction { .. })),
                "{action:?} is the workspace's own"
            );
            assert!(workspace.contains_tab(elsewhere));
        }
    }

    #[test]
    fn a_bulk_close_on_a_tab_with_nothing_to_close_does_nothing() {
        let mut workspace = empty();
        let (first, _second) = (open(&mut workspace, "a"), open(&mut workspace, "b"));
        workspace.take_events();

        send(
            &mut workspace,
            Message::TabAction(first, TabAction::CloseLeft),
        );

        assert_eq!(workspace.tabs().count(), 2);
        assert!(workspace.take_events().is_empty());
    }

    /// Three tabs in one tile, the last (active) one held by a script's run.
    fn three_with_the_last_held() -> (Workspace, Vec<TabId>) {
        let mut workspace = empty();
        let tabs: Vec<TabId> = ["a", "b", "c"]
            .into_iter()
            .map(|title| open(&mut workspace, title))
            .collect();
        let last = tabs[2];
        workspace.set_tab_holds(|id| (id == last).then(|| script_hold(Duration::ZERO)));
        workspace.take_events();
        (workspace, tabs)
    }

    #[test]
    fn every_user_close_of_a_held_tab_closes_nothing_and_asks_once() {
        type Case = (
            &'static str,
            fn(&[TabId], Pane) -> Message,
            fn(&[TabId], Pane) -> CloseRequest,
        );
        let cases: [Case; 7] = [
            (
                "tab button",
                |tabs, _| Message::CloseTab(tabs[2]),
                |tabs, _| CloseRequest::Tab(tabs[2]),
            ),
            (
                "menu Close",
                |tabs, _| Message::TabAction(tabs[2], TabAction::Close),
                |tabs, _| CloseRequest::Tab(tabs[2]),
            ),
            (
                "Ctrl+W",
                |_, _| Message::Action(Action::CloseTab),
                |tabs, _| CloseRequest::Tab(tabs[2]),
            ),
            (
                "Close right",
                |tabs, _| Message::TabAction(tabs[1], TabAction::CloseRight),
                |tabs, _| CloseRequest::Tabs(vec![tabs[2]]),
            ),
            (
                "Close others",
                |tabs, _| Message::TabAction(tabs[0], TabAction::CloseOthers),
                |tabs, _| CloseRequest::Tabs(vec![tabs[1], tabs[2]]),
            ),
            (
                "Close tile",
                |_, pane| Message::CloseTile(pane),
                |_, pane| CloseRequest::Tile(pane),
            ),
            (
                "Close all",
                |_, _| Message::CloseAll,
                |_, _| CloseRequest::All,
            ),
        ];
        for (name, message, request) in cases {
            let (mut workspace, tabs) = three_with_the_last_held();
            let pane = workspace.focused_pane();

            send(&mut workspace, message(&tabs, pane));

            assert_eq!(workspace.tabs().count(), 3, "{name}: nothing closed");
            let asked = request(&tabs, pane);
            assert_eq!(
                workspace.take_events(),
                [Event::CloseHeldRequested {
                    request: asked.clone(),
                    held: vec![(tabs[2], "deploy.lua".to_owned())],
                }],
                "{name}: one question and no TabClosed"
            );

            workspace.perform_close(asked);
            assert!(!workspace.contains_tab(tabs[2]), "{name}: answered");
            assert!(closed(&workspace.take_events()) >= 1);
        }
    }

    #[test]
    fn a_close_that_misses_the_held_tab_goes_ahead_and_a_released_tab_closes_as_before() {
        let (mut workspace, tabs) = three_with_the_last_held();

        send(
            &mut workspace,
            Message::TabAction(tabs[2], TabAction::CloseLeft),
        );
        assert_eq!(titles(&workspace), [vec!["c".to_owned()]]);
        assert_eq!(closed(&workspace.take_events()), 2);

        workspace.set_tab_holds(|_| None);
        send(&mut workspace, Message::CloseTab(tabs[2]));
        assert_eq!(workspace.tabs().count(), 0);
        assert_eq!(closed(&workspace.take_events()), 1);
    }

    #[test]
    fn a_question_names_every_held_tab_and_the_programmatic_closes_never_ask() {
        let mut workspace = empty();
        let tabs: Vec<TabId> = ["a", "b", "c"]
            .into_iter()
            .map(|title| open(&mut workspace, title))
            .collect();
        workspace.set_tab_holds(|id| (id != tabs[1]).then(|| script_hold(Duration::ZERO)));
        workspace.take_events();

        send(&mut workspace, Message::CloseAll);
        let events = workspace.take_events();
        assert_eq!(
            events,
            [Event::CloseHeldRequested {
                request: CloseRequest::All,
                held: vec![
                    (tabs[0], "deploy.lua".to_owned()),
                    (tabs[2], "deploy.lua".to_owned())
                ],
            }]
        );

        let detached = workspace.detach_tab(tabs[0]).expect("detaches");
        assert_eq!(detached.id(), tabs[0]);
        assert!(
            workspace.take_events().is_empty(),
            "moving a tab asks nothing"
        );

        assert!(workspace.close_tab(tabs[1]));
        workspace.close_all();
        assert_eq!(closed(&workspace.take_events()), 2);

        let (mut again, _) = three_with_the_last_held();
        again.shut_down();
        assert_eq!(closed(&again.take_events()), 3);
    }

    #[test]
    fn a_menu_of_a_tab_that_closes_goes_away_and_a_stale_request_opens_nothing() {
        let mut workspace = empty();
        let first = open(&mut workspace, "a");
        send(&mut workspace, Message::TabMenu(first, Point::ORIGIN));
        assert_eq!(workspace.open_tab_menu(), Some(first));

        workspace.close_tab(first);
        assert_eq!(workspace.open_tab_menu(), None);

        send(&mut workspace, Message::TabMenu(first, Point::ORIGIN));
        send(&mut workspace, Message::TabMenuKey(first));
        assert_eq!(workspace.open_tab_menu(), None);
    }

    fn shown_messages(messages: &[Message]) -> Vec<String> {
        messages.iter().map(|m| format!("{m:?}")).collect()
    }

    #[test]
    fn the_menu_key_and_shift_f10_open_the_menu_of_the_focused_tab_and_escape_closes_it() {
        use crate::dialogs::keys::harness::{Ui, press};

        let mut workspace = empty();
        let first = open(&mut workspace, "a");
        let _second = open(&mut workspace, "b");
        let key = TabMenu::key_id(first);

        let mut ui = Ui::new(workspace.view(TerminalTheme::default()));
        assert!(
            ui.send(&[press(Named::ContextMenu, false)], None)
                .is_empty(),
            "no tab has focus yet"
        );
        ui.focus(key.clone());
        for event in [
            press(Named::ContextMenu, false),
            test_support::key_press(Key::Named(Named::F10), Modifiers::SHIFT, None),
        ] {
            let opened = ui.send(&[event], None);
            assert_eq!(
                shown_messages(&opened),
                [format!("{:?}", Message::TabMenuKey(first))]
            );
        }
        drop(ui);

        send(&mut workspace, Message::TabMenuKey(first));
        assert_eq!(workspace.open_tab_menu(), Some(first));
        let mut ui = Ui::new(workspace.view(TerminalTheme::default()));
        let closed = ui.send(&[press(Named::Escape, false)], None);
        assert_eq!(
            shown_messages(&closed),
            [format!("{:?}", Message::TabMenuClose)]
        );
    }

    #[test]
    fn only_an_enabled_item_can_be_chosen_from_the_keyboard() {
        use crate::dialogs::keys::harness::{Ui, press};

        let mut workspace = empty();
        let first = open(&mut workspace, "a");
        send(&mut workspace, Message::TabMenuKey(first));
        // The host allows nothing but Close, as for a tab with no session.
        workspace.set_open_tab_menu(TabMenuState::default());

        let mut ui = Ui::new(workspace.view(TerminalTheme::default()));
        let mut published = Vec::new();
        for named in [Named::ArrowDown, Named::ArrowUp, Named::Home, Named::End] {
            published.extend(ui.send(&[press(named, false)], None));
        }
        assert!(
            published.is_empty(),
            "moving the highlight publishes nothing"
        );
        published.extend(ui.send(&[press(Named::Enter, false)], None));

        assert_eq!(
            shown_messages(&published),
            [
                format!("{:?}", Message::TabAction(first, TabAction::Close)),
                format!("{:?}", Message::TabMenuClose),
            ]
        );
    }

    #[test]
    fn a_menu_choice_in_flight_under_a_modal_is_dropped_for_keys_only() {
        let mut workspace = empty();
        let first = open(&mut workspace, "a");
        workspace.set_modal(true);

        send(&mut workspace, Message::TabMenuKey(first));

        assert_eq!(workspace.open_tab_menu(), None, "a key under a modal");
    }

    #[test]
    fn a_bell_marks_a_background_tab_until_it_is_shown() {
        let mut workspace = empty();
        let first = open(&mut workspace, "a");
        let second = open(&mut workspace, "b");

        workspace.ring_bell(second);
        assert!(
            !tab_of(&workspace, second).bell(),
            "the active tab is in view"
        );

        workspace.ring_bell(first);
        workspace.ring_bell(first);
        assert!(tab_of(&workspace, first).bell());

        let pane = workspace.tiling.focus();
        send(&mut workspace, Message::TabPressed(pane, first));
        assert!(
            !tab_of(&workspace, first).bell(),
            "showing the tab answers the bell"
        );
    }

    #[test]
    fn new_output_marks_a_background_tab_blue_until_it_is_shown() {
        use crate::theme::TabStatus;

        let mut workspace = empty();
        let first = open(&mut workspace, "a");
        let second = open(&mut workspace, "b");
        let live = TabSignal {
            connection: ConnState::Live,
            prompting: false,
        };
        workspace.set_tab_signals(|_| live);
        let status = |workspace: &Workspace, id| tab_of(workspace, id).status();

        workspace.mark_changed(second);
        assert_eq!(status(&workspace, second), TabStatus::Active, "in view");

        workspace.mark_changed(first);
        workspace.mark_changed(first);
        assert!(tab_of(&workspace, first).changed());
        assert_eq!(status(&workspace, first), TabStatus::Changed);

        let pane = workspace.tiling.focus();
        send(&mut workspace, Message::TabPressed(pane, first));
        assert!(
            !tab_of(&workspace, first).changed(),
            "showing the tab clears it"
        );
        assert_eq!(status(&workspace, first), TabStatus::Active);
    }

    #[test]
    fn tab_signals_reach_every_tab_and_are_replaced_on_each_push() {
        let mut workspace = empty();
        let (a, b) = (open(&mut workspace, "a"), open(&mut workspace, "b"));
        let waiting = TabSignal {
            connection: ConnState::Connecting,
            prompting: true,
        };
        let signal_of = |workspace: &Workspace| [a, b].map(|id| tab_of(workspace, id).status());

        workspace.set_tab_signals(|id| {
            if id == a {
                waiting
            } else {
                TabSignal::default()
            }
        });
        assert_eq!(
            signal_of(&workspace),
            [
                crate::theme::TabStatus::Waiting,
                crate::theme::TabStatus::Neutral
            ]
        );

        workspace.set_tab_signals(|_| TabSignal::default());
        assert_eq!(
            signal_of(&workspace),
            [crate::theme::TabStatus::Neutral; 2],
            "answering the prompt makes the tab neutral again"
        );
    }

    #[test]
    fn a_down_session_marks_its_terminal_ended_and_a_reconnect_clears_it() {
        let mut workspace = empty();
        let shell = workspace.open_terminal("shell", None, Terminal::interim(policy()));
        let other = open(&mut workspace, "files");
        let ended = |workspace: &Workspace| {
            tab_of(workspace, shell)
                .content()
                .terminal()
                .expect("terminal")
                .is_session_ended()
        };
        let state = |connection| TabSignal {
            connection,
            prompting: false,
        };

        assert!(!ended(&workspace));
        workspace.set_tab_signals(|_| state(ConnState::Live));
        assert!(!ended(&workspace));
        workspace.set_tab_signals(|_| state(ConnState::Down));
        assert!(ended(&workspace));
        assert!(tab_of(&workspace, other).content().terminal().is_none());
        workspace.set_tab_signals(|_| state(ConnState::Connecting));
        assert!(!ended(&workspace), "reconnecting is not down");
        workspace.set_tab_signals(|_| state(ConnState::Down));
        workspace.set_tab_signals(|_| TabSignal::default());
        assert!(!ended(&workspace), "a tab that is no session is not ended");
    }

    #[test]
    fn broadcast_members_are_replaced_not_added_to() {
        let mut workspace = empty();
        let (a, b) = (open(&mut workspace, "a"), open(&mut workspace, "b"));
        let marked =
            |workspace: &Workspace| [a, b].map(|id| tab_of(workspace, id).broadcast_member());

        workspace.set_broadcast_members(&HashSet::from([a]));
        assert_eq!(marked(&workspace), [true, false]);

        workspace.set_broadcast_members(&HashSet::from([b]));
        assert_eq!(marked(&workspace), [false, true]);

        workspace.set_broadcast_members(&HashSet::new());
        assert_eq!(marked(&workspace), [false, false]);
    }

    /// `tabs` real terminals spread over `tiles` tiles.
    fn with_terminals(tiles: usize, tabs_per_tile: usize) -> Workspace {
        let mut workspace = empty();
        for tile in 0..tiles {
            if tile > 0 {
                let focus = workspace.tiling.focus();
                let axis = if tile % 2 == 0 {
                    Axis::Horizontal
                } else {
                    Axis::Vertical
                };
                workspace.tiling.split(focus, axis).expect("split");
            }
            for _ in 0..tabs_per_tile {
                let pane = workspace.tiling.focus();
                workspace.open_new_terminal(pane);
            }
        }
        workspace
    }

    /// How many controls in the workspace view open a new tab in `pane`: the tile's `+`, plus
    /// the New connection button when the tile is empty.
    fn new_tab_controls(workspace: &Workspace, pane: Pane) -> usize {
        use crate::panels::focus_probe::Probe;

        Probe::new(workspace.view(TerminalTheme::default()))
            .activate_each(Named::Enter)
            .iter()
            .flatten()
            .filter(|message| matches!(message, Message::NewTab(target) if *target == pane))
            .count()
    }

    #[test]
    fn a_new_workspace_has_no_tab_and_offers_a_new_connection() {
        let mut workspace = Workspace::new(policy());
        let pane = workspace.focused_pane();

        assert_eq!(workspace.tabs().count(), 0);
        assert_eq!(workspace.tile_count(), 1);
        assert!(workspace.active_tab().is_none());
        assert_eq!(workspace.live_tracker().live(), 0);
        assert_eq!(
            new_tab_controls(&workspace, pane),
            2,
            "the tile's + and the empty-tile button"
        );

        let task = workspace.update(Message::NewTab(pane));
        assert_eq!(workspace.prompt_pane(), Some(pane));
        assert_eq!(task.units(), 1, "the prompt takes the keyboard");
    }

    #[test]
    fn the_keyboard_actions_on_the_empty_tile_do_nothing() {
        let mut workspace = Workspace::new(policy());

        for action in [Action::CloseTab, Action::NextTab, Action::PreviousTab] {
            send(&mut workspace, Message::Action(action));
        }

        assert_eq!(workspace.tile_count(), 1);
        assert_eq!(workspace.tabs().count(), 0);
        assert!(workspace.take_events().is_empty());

        send(&mut workspace, Message::Action(Action::NewTab));
        assert_eq!(workspace.prompt_pane(), Some(workspace.focused_pane()));
    }

    // ---- Teardown (the Tabby-class leak) ----

    const OPENED: usize = 12;

    #[test]
    fn closing_every_tab_with_its_button_drops_every_terminal() {
        let mut workspace = with_terminals(3, OPENED / 3);
        assert_eq!(workspace.live_tracker().live(), OPENED);
        assert_eq!(workspace.tile_count(), 3);

        let ids: Vec<TabId> = workspace.tabs().map(Tab::id).collect();
        for id in ids {
            send(&mut workspace, Message::CloseTab(id));
        }

        assert_eq!(workspace.live_tracker().live(), 0);
        assert_eq!(workspace.tabs().count(), 0);
        assert_eq!(closed(&workspace.take_events()), OPENED);
        assert_eq!(workspace.tile_count(), 1, "the last tile stays");
    }

    #[test]
    fn closing_every_tile_drops_every_terminal() {
        let mut workspace = with_terminals(4, OPENED / 4);
        assert_eq!(workspace.live_tracker().live(), OPENED);

        let panes: Vec<Pane> = workspace.tiling.tiles().map(|(pane, _)| pane).collect();
        for pane in panes {
            send(&mut workspace, Message::CloseTile(pane));
        }

        assert_eq!(workspace.live_tracker().live(), 0);
        assert_eq!(closed(&workspace.take_events()), OPENED);
        assert_eq!(workspace.tile_count(), 1);
    }

    #[test]
    fn close_all_drops_every_terminal() {
        let mut workspace = with_terminals(3, OPENED / 3);
        assert_eq!(workspace.live_tracker().live(), OPENED);

        send(&mut workspace, Message::CloseAll);

        assert_eq!(workspace.live_tracker().live(), 0);
        assert_eq!(closed(&workspace.take_events()), OPENED);
        assert_eq!(workspace.tile_count(), 1);
    }

    #[test]
    fn closing_tabs_with_the_keyboard_drops_them_too() {
        let mut workspace = with_terminals(2, 3);
        assert_eq!(workspace.live_tracker().live(), 6);

        for _ in 0..6 {
            send(&mut workspace, Message::Action(Action::CloseTab));
        }

        assert_eq!(workspace.live_tracker().live(), 0);
        assert_eq!(closed(&workspace.take_events()), 6);
    }

    #[test]
    fn restoring_a_layout_drops_the_tabs_it_replaces() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut first = empty();
        first.load_persisted(dir.path());
        open(&mut first, "a");
        open(&mut first, "b");

        let mut second = with_terminals(2, 2);
        second.load_persisted(dir.path());
        assert!(second.persistence.offer.is_some());
        assert_eq!(second.live_tracker().live(), 4);
        second.take_events();

        send(&mut second, Message::RestoreAccepted);

        assert_eq!(
            second.live_tracker().live(),
            2,
            "only the restored tabs live"
        );
        assert_eq!(
            closed(&second.take_events()),
            4,
            "each replaced tab is reported so its session can be torn down"
        );
    }

    #[test]
    fn a_dropped_workspace_leaves_no_live_tabs() {
        let workspace = with_terminals(2, 3);
        let tracker = workspace.live_tracker().clone();
        assert_eq!(tracker.live(), 6);

        drop(workspace);

        assert_eq!(tracker.live(), 0);
    }

    #[test]
    fn detaching_keeps_the_tab_alive_and_reports_no_close() {
        let mut workspace = empty();
        let keep = open(&mut workspace, "keep");
        let moved = workspace.open_content("moved", Some("s".into()), placeholder());

        let detached = workspace.detach_tab(moved).expect("detached");
        assert_eq!(detached.title(), "moved");
        assert_eq!(detached.session(), Some("s"));
        assert_eq!(
            workspace.live_tracker().live(),
            2,
            "still alive, just not shown"
        );
        assert!(workspace.take_events().is_empty());
        assert_eq!(workspace.tabs().map(Tab::id).collect::<Vec<_>>(), [keep]);

        let attached = workspace.attach_tab(detached);
        assert_eq!(attached, moved);
        assert_eq!(workspace.tabs().count(), 2);
    }

    // ---- Tab drag ----

    fn drag_tab(workspace: &mut Workspace, pane: Pane, tab: TabId, target: DropTarget) {
        send(workspace, Message::TabPressed(pane, tab));
        send(workspace, Message::DragMoved(Point::new(100.0, 100.0)));
        send(workspace, Message::DragMoved(Point::new(160.0, 100.0)));
        send(workspace, Message::DragOver(target));
        send(workspace, Message::DragReleased);
    }

    // ---- Tab bar scrolling ----

    /// A workspace of `count` tabs whose bar has already been scrolled to the active one.
    fn crowded(count: usize) -> (Workspace, Pane, Vec<TabId>) {
        let mut workspace = empty();
        let tabs = (0..count)
            .map(|n| open(&mut workspace, &format!("tab {n}")))
            .collect();
        let pane = workspace.tiling.focus();
        send(&mut workspace, Message::Focus(pane));
        (workspace, pane, tabs)
    }

    #[test]
    fn activating_a_tab_scrolls_the_bar_to_it() {
        let (mut workspace, pane, tabs) = crowded(30);

        let task = workspace.update(Message::TabPressed(pane, tabs[0]));
        assert_eq!(task.units(), 1, "scroll to the first tab");
        send(&mut workspace, Message::DragCancelled);

        let task = workspace.update(Message::TabPressed(pane, tabs[0]));
        assert_eq!(task.units(), 0, "already revealed");
        send(&mut workspace, Message::DragCancelled);

        let task = workspace.update(Message::TabPressed(pane, tabs[29]));
        assert_eq!(task.units(), 1, "scroll to the 30th tab");
    }

    #[test]
    fn the_keyboard_scrolls_the_bar_too() {
        let (mut workspace, _, _) = crowded(30);

        let next = workspace.update(Message::Action(Action::NextTab));

        assert_eq!(next.units(), 1);
    }

    // ---- The connect prompt ----

    fn prompt(workspace: &mut Workspace, message: connect_bar::Message) {
        send(workspace, Message::ConnectBar(message));
    }

    fn terminal_focused(workspace: &Workspace) -> bool {
        workspace
            .active_tab()
            .and_then(|tab| tab.content().terminal())
            .is_some_and(Terminal::is_focused)
    }

    #[test]
    fn a_new_tab_is_the_connect_prompt_not_a_terminal_and_escape_closes_it() {
        let mut workspace = empty();
        let pane = workspace.focused_pane();

        let task = workspace.update(Message::NewTab(pane));

        assert_eq!(workspace.tabs().count(), 0, "no interim terminal");
        assert_eq!(workspace.prompt_pane(), Some(pane));
        assert!(workspace.prompt_has_focus());
        assert_eq!(task.units(), 1, "its input takes the keyboard");
        drop(workspace.view(TerminalTheme::default()));

        prompt(&mut workspace, connect_bar::Message::Escape);
        assert_eq!(workspace.prompt_pane(), None);
        assert!(workspace.take_events().is_empty());
    }

    #[test]
    fn the_shortcut_covers_the_active_terminal_which_gets_the_keyboard_back_on_escape() {
        let mut workspace = with_terminals(1, 1);
        assert!(terminal_focused(&workspace));

        let _ = workspace.update(Message::Action(Action::NewTab));

        assert_eq!(workspace.tabs().count(), 1);
        assert_eq!(workspace.prompt_pane(), Some(workspace.focused_pane()));
        assert!(
            !terminal_focused(&workspace),
            "no typing into the hidden tab"
        );

        prompt(&mut workspace, connect_bar::Message::Escape);
        assert!(terminal_focused(&workspace));
    }

    #[test]
    fn the_prompt_asks_the_host_for_a_session_or_a_host_with_its_tile_focused() {
        let mut workspace = with_terminals(2, 1);
        let first = workspace
            .tiling
            .tiles()
            .map(|(pane, _)| pane)
            .next()
            .expect("tile");
        assert_ne!(workspace.focused_pane(), first);
        let saved = ConnectMatch {
            id: SessionId::random(),
            name: "web".into(),
            host: "web.example".into(),
            protocol: "SSH",
            parent: Some("prod".into()),
        };

        send(&mut workspace, Message::NewTab(first));
        assert_eq!(workspace.focused_pane(), first);
        prompt(&mut workspace, connect_bar::Message::Input("we".into()));
        assert_eq!(workspace.take_prompt_query().as_deref(), Some("we"));
        workspace.set_prompt_matches(vec![saved.clone()]);
        prompt(&mut workspace, connect_bar::Message::Submit);

        assert_eq!(workspace.take_events(), [Event::OpenSession(saved.id)]);
        assert_eq!(workspace.prompt_pane(), None);
        assert_eq!(workspace.focused_pane(), first);

        send(&mut workspace, Message::NewTab(first));
        prompt(
            &mut workspace,
            connect_bar::Message::Input("bob@db:2222".into()),
        );
        workspace.set_prompt_matches(Vec::new());
        prompt(&mut workspace, connect_bar::Message::Submit);
        assert_eq!(
            workspace.take_events(),
            [Event::ConnectRequested(QuickConnect {
                protocol: crate::panels::session_tree::QuickProtocol::Ssh,
                username: Some("bob".into()),
                host: "db".into(),
                port: 2222,
                port_typed: true,
            })]
        );
    }

    #[test]
    fn moving_to_another_tile_closes_the_prompt() {
        let mut workspace = with_terminals(2, 1);
        let panes: Vec<Pane> = workspace.tiling.tiles().map(|(pane, _)| pane).collect();

        send(&mut workspace, Message::NewTab(panes[0]));
        prompt(&mut workspace, connect_bar::Message::Input("typed".into()));
        send(&mut workspace, Message::Focus(panes[1]));

        assert_eq!(workspace.prompt_pane(), None);
        send(&mut workspace, Message::NewTab(panes[0]));
        assert_eq!(workspace.take_prompt_query(), None, "a fresh prompt");
    }

    #[test]
    fn pressing_a_tab_closes_the_connect_prompt_and_shows_that_tab() {
        let mut workspace = with_terminals(1, 2);
        let pane = workspace.focused_pane();
        let tabs: Vec<TabId> = workspace.tabs().map(Tab::id).collect();
        assert_eq!(workspace.active_tab().map(Tab::id), Some(tabs[1]));

        // The other tab, then the one that is already active.
        for pressed in [tabs[0], tabs[0]] {
            send(&mut workspace, Message::NewTab(pane));
            prompt(&mut workspace, connect_bar::Message::Input("typed".into()));
            assert_eq!(workspace.prompt_pane(), Some(pane));

            send(&mut workspace, Message::TabPressed(pane, pressed));

            assert_eq!(workspace.prompt_pane(), None);
            assert_eq!(workspace.active_tab().map(Tab::id), Some(pressed));
            assert!(
                terminal_focused(&workspace),
                "the shown tab has the keyboard"
            );
        }
        send(&mut workspace, Message::NewTab(pane));
        assert_eq!(
            workspace.take_prompt_query(),
            None,
            "what was typed is gone"
        );
    }

    #[test]
    fn escape_closes_the_connect_prompt_whichever_control_has_the_focus() {
        let mut workspace = with_terminals(1, 1);
        let pane = workspace.focused_pane();
        let window = window::Id::unique();
        let escape = iced::Event::Keyboard(press(Key::Named(Named::Escape), Modifiers::empty()));
        let heard = |workspace: &Workspace| {
            deliver(
                workspace.subscription(),
                window,
                std::slice::from_ref(&escape),
            )
        };
        assert!(heard(&workspace).is_empty(), "no prompt: nothing to close");

        send(&mut workspace, Message::NewTab(pane));
        prompt(&mut workspace, connect_bar::Message::Focused(false));
        let messages = heard(&workspace);
        assert!(
            matches!(
                messages.as_slice(),
                [(Some(from), Message::ConnectBar(connect_bar::Message::Escape))] if *from == window
            ),
            "the prompt hears Escape: {}",
            messages.len()
        );
        for (_, message) in messages {
            send(&mut workspace, message);
        }
        assert_eq!(workspace.prompt_pane(), None);
        assert!(heard(&workspace).is_empty(), "closed: no longer listening");

        send(&mut workspace, Message::NewTab(pane));
        workspace.set_modal(true);
        assert!(heard(&workspace).is_empty(), "a modal owns the keyboard");
    }

    #[test]
    fn an_escape_a_control_already_used_does_not_close_the_prompt_twice() {
        let window = window::Id::unique();
        let escape = iced::Event::Keyboard(press(Key::Named(Named::Escape), Modifiers::empty()));

        assert!(prompt_event(escape.clone(), event::Status::Captured, window).is_none());
        assert!(prompt_event(escape, event::Status::Ignored, window).is_some());
        let typed = iced::Event::Keyboard(press(Key::Named(Named::Enter), Modifiers::empty()));
        assert!(prompt_event(typed, event::Status::Ignored, window).is_none());
    }

    #[test]
    fn a_tab_opened_by_the_host_is_scrolled_to_on_the_next_update() {
        let (mut workspace, pane, _) = crowded(30);
        open(&mut workspace, "from a session");

        let task = workspace.update(Message::Focus(pane));

        assert_eq!(task.units(), 1);
    }

    #[test]
    fn a_dragged_tab_scrolls_the_bar_once_per_slot_it_enters() {
        let (mut workspace, pane, tabs) = crowded(30);
        send(&mut workspace, Message::TabPressed(pane, tabs[29]));
        send(&mut workspace, Message::DragMoved(Point::new(100.0, 100.0)));
        send(&mut workspace, Message::DragMoved(Point::new(160.0, 100.0)));
        let slot = |index| DropTarget::Tab { tile: pane, index };

        assert_eq!(workspace.update(Message::DragOver(slot(3))).units(), 1);
        assert_eq!(
            workspace.update(Message::DragOver(slot(3))).units(),
            0,
            "the pointer moving inside the slot"
        );
        assert_eq!(workspace.update(Message::DragOver(slot(4))).units(), 1);
        let zone = DropTarget::Zone {
            tile: pane,
            zone: DropZone::Center,
        };
        assert_eq!(workspace.update(Message::DragOver(zone)).units(), 0);

        send(&mut workspace, Message::DragOver(slot(3)));
        send(&mut workspace, Message::DragReleased);
        assert_eq!(
            workspace.tiling.tile(pane).map(Tile::active_index),
            Some(3),
            "the drop slot is the tab's index, wherever the bar is scrolled"
        );
    }

    #[test]
    fn a_wheel_turn_the_bar_did_not_use_scrolls_it_sideways() {
        let (mut workspace, pane, _) = crowded(30);

        assert_eq!(
            workspace.update(Message::TabBarWheel(pane, 60.0)).units(),
            1
        );
        assert_eq!(workspace.update(Message::TabBarWheel(pane, 0.0)).units(), 0);
    }

    #[test]
    fn a_tile_shown_again_after_a_maximize_gets_its_tab_scroll_back() {
        let (mut workspace, pane, _) = crowded(30);
        send(&mut workspace, Message::Split(pane, Axis::Vertical));
        let other = workspace.tiling.focus();
        assert_ne!(other, pane);

        let recorded = workspace.update(Message::TabBarScrolled(pane, 120.0));
        assert_eq!(recorded.units(), 0, "recording an offset scrolls nothing");
        assert_eq!(workspace.tab_offsets.get(&pane), Some(&120.0));

        let hidden = workspace.update(Message::ToggleMaximize(other));
        assert_eq!(workspace.tiling.maximized(), Some(other));
        assert_eq!(
            hidden.units(),
            0,
            "nothing to scroll while the tile is hidden"
        );

        let shown = workspace.update(Message::ToggleMaximize(other));
        assert_eq!(workspace.tiling.maximized(), None);
        assert_eq!(shown.units(), 1, "the scrolled tile is scrolled back");
        assert_eq!(workspace.tab_offsets.get(&pane), Some(&120.0));
    }

    #[test]
    fn restoring_a_maximize_scrolls_no_tile_that_was_never_scrolled() {
        let (mut workspace, pane, _) = crowded(30);
        send(&mut workspace, Message::Split(pane, Axis::Vertical));
        let other = workspace.tiling.focus();
        send(&mut workspace, Message::TabBarScrolled(pane, 0.0));

        send(&mut workspace, Message::ToggleMaximize(other));
        let shown = workspace.update(Message::ToggleMaximize(other));

        assert_eq!(shown.units(), 0);
    }

    #[test]
    fn a_closed_tile_forgets_its_tab_scroll() {
        let (mut workspace, pane, _) = crowded(30);
        send(&mut workspace, Message::Split(pane, Axis::Vertical));
        let other = workspace.tiling.focus();
        send(&mut workspace, Message::TabBarScrolled(other, 40.0));
        assert!(workspace.tab_offsets.contains_key(&other));

        workspace.close_tile(other);

        assert!(!workspace.tab_offsets.contains_key(&other));
    }

    #[test]
    fn dragging_a_tab_onto_a_tile_edge_tiles_it_into_a_new_pane() {
        let mut workspace = empty();
        open(&mut workspace, "a");
        let dragged = open(&mut workspace, "b");
        let pane = workspace.tiling.focus();

        drag_tab(
            &mut workspace,
            pane,
            dragged,
            DropTarget::Zone {
                tile: pane,
                zone: DropZone::Right,
            },
        );

        assert_eq!(workspace.tile_count(), 2);
        assert_eq!(titles(&workspace), [vec!["a"], vec!["b"]]);
        assert_eq!(workspace.active_tab().map(Tab::id), Some(dragged));
        assert!(workspace.drag.is_none());
        assert_eq!(workspace.live_tracker().live(), 2, "moving closes nothing");
        assert!(workspace.take_events().is_empty());
    }

    #[test]
    fn dragging_a_tab_onto_another_tab_reorders_it() {
        let mut workspace = empty();
        let first = open(&mut workspace, "a");
        open(&mut workspace, "b");
        open(&mut workspace, "c");
        let pane = workspace.tiling.focus();

        drag_tab(
            &mut workspace,
            pane,
            first,
            DropTarget::Tab {
                tile: pane,
                index: 2,
            },
        );

        assert_eq!(titles(&workspace), [vec!["b", "c", "a"]]);
    }

    #[test]
    fn a_plain_click_on_a_tab_activates_it_and_never_restructures() {
        let mut workspace = empty();
        let first = open(&mut workspace, "a");
        open(&mut workspace, "b");
        let pane = workspace.tiling.focus();

        send(&mut workspace, Message::TabPressed(pane, first));
        send(&mut workspace, Message::DragMoved(Point::new(50.0, 50.0)));
        send(&mut workspace, Message::DragMoved(Point::new(52.0, 51.0)));
        send(
            &mut workspace,
            Message::DragOver(DropTarget::Zone {
                tile: pane,
                zone: DropZone::Left,
            }),
        );
        send(&mut workspace, Message::DragReleased);

        assert_eq!(workspace.active_tab().map(Tab::id), Some(first));
        assert_eq!(workspace.tile_count(), 1);
        assert_eq!(titles(&workspace), [vec!["a", "b"]]);
    }

    #[test]
    fn escape_cancels_a_drag_without_moving_the_tab() {
        let mut workspace = empty();
        open(&mut workspace, "a");
        let dragged = open(&mut workspace, "b");
        let pane = workspace.tiling.focus();

        send(&mut workspace, Message::TabPressed(pane, dragged));
        send(&mut workspace, Message::DragMoved(Point::new(0.0, 0.0)));
        send(&mut workspace, Message::DragMoved(Point::new(90.0, 0.0)));
        send(
            &mut workspace,
            Message::DragOver(DropTarget::Zone {
                tile: pane,
                zone: DropZone::Right,
            }),
        );
        send(&mut workspace, Message::DragCancelled);
        send(&mut workspace, Message::DragReleased);

        assert_eq!(workspace.tile_count(), 1);
    }

    #[test]
    fn releasing_a_tab_outside_the_window_emits_the_drag_out_event() {
        let mut workspace = empty();
        open(&mut workspace, "a");
        let dragged = open(&mut workspace, "b");
        let pane = workspace.tiling.focus();
        let window = window::Id::unique();

        send(&mut workspace, Message::TabPressed(pane, dragged));
        send(&mut workspace, Message::DragMoved(Point::new(0.0, 0.0)));
        send(&mut workspace, Message::DragMoved(Point::new(90.0, 0.0)));
        send(&mut workspace, Message::DragCursorLeft(window));
        send(&mut workspace, Message::DragMoved(Point::new(-40.0, 25.0)));
        send(&mut workspace, Message::DragReleased);

        assert_eq!(
            workspace.take_events(),
            [Event::TabDraggedOut {
                tab: dragged,
                window,
                at: Some(Point::new(-40.0, 25.0)),
            }]
        );
        assert_eq!(titles(&workspace), [vec!["a", "b"]], "nothing moved yet");
    }

    #[test]
    fn closing_the_dragged_tab_ends_the_drag() {
        let mut workspace = empty();
        let dragged = open(&mut workspace, "a");
        let pane = workspace.tiling.focus();
        send(&mut workspace, Message::TabPressed(pane, dragged));

        send(&mut workspace, Message::CloseTab(dragged));

        assert!(workspace.drag.is_none());
    }

    #[test]
    fn the_drag_state_reports_an_active_drag_outside_and_its_last_point() {
        let mut workspace = empty();
        let dragged = open(&mut workspace, "a");
        let pane = workspace.tiling.focus();
        let window = window::Id::unique();

        send(&mut workspace, Message::TabPressed(pane, dragged));
        assert_eq!(workspace.drag_state(), None, "a press is no drag yet");
        send(&mut workspace, Message::DragMoved(Point::new(0.0, 0.0)));
        send(&mut workspace, Message::DragMoved(Point::new(90.0, 0.0)));
        assert_eq!(
            workspace.drag_state(),
            Some((dragged, false, Some(Point::new(90.0, 0.0))))
        );
        send(&mut workspace, Message::DragCursorLeft(window));
        send(&mut workspace, Message::DragMoved(Point::new(-30.0, 5.0)));
        assert_eq!(
            workspace.drag_state(),
            Some((dragged, true, Some(Point::new(-30.0, 5.0))))
        );

        workspace.set_outgoing_drop(Some("there".to_owned()));
        send(&mut workspace, Message::DragCancelled);
        assert_eq!(workspace.drag_state(), None);
        assert_eq!(workspace.outgoing_drop(), None, "the drag ended");
    }

    #[test]
    fn the_drop_cues_are_drawn_over_the_workspace_only_while_set() {
        use crate::panels::row_cues::{insertion_line_color, paint};

        let catalog = crate::theme::ThemeCatalog::builtin();
        let theme = catalog.themes()[0].iced();
        let background = theme.palette().background;
        let line = paint::rgb8(insertion_line_color(&theme));
        let fill = paint::rgb8(crate::theme::Derived::drop_fill(&theme, true));
        let mut workspace = empty();
        // The left and right edge halfway down, and how many pixels show the label's fill.
        let draw = |workspace: &Workspace| {
            let image = paint::render(
                workspace.view(TerminalTheme::default()),
                &theme,
                iced::Size::new(400, 300),
                background,
            );
            let filled = (0..300)
                .flat_map(|y| (0..400).map(move |x| (x, y)))
                .filter(|&(x, y)| image.rgb(x, y) == fill)
                .count();
            (image.rgb(0, 150), image.rgb(399, 150), filled)
        };

        let (left, right, plain) = draw(&workspace);
        assert_ne!(left, line);
        assert_ne!(right, line);

        workspace.set_incoming_drop(true);
        let (left, right, filled) = draw(&workspace);
        assert_eq!((left, right), (line, line), "the target is outlined");
        assert!(filled > plain + 100, "the target shows its label");

        workspace.set_incoming_drop(false);
        workspace.set_outgoing_drop(Some(strings::TAB_DROP_NEW_WINDOW.to_owned()));
        let (left, _, filled) = draw(&workspace);
        assert_ne!(left, line, "the source is not outlined");
        assert!(filled > plain + 100, "the source shows its label");

        workspace.set_outgoing_drop(None);
        assert_eq!(draw(&workspace).2, plain, "nothing is left once cleared");
    }

    // ---- Tiles ----

    /// A display and a terminal never both have the keyboard.
    #[test]
    fn a_clicked_display_takes_the_keyboard_from_the_terminal_and_gives_it_back() {
        let mut workspace = empty();
        let display_tab = workspace.open_content(
            "desk",
            None,
            Content::RemoteDisplay(Box::new(RemoteDisplay::blank())),
        );
        let display_pane = workspace.tiling.focus();
        send(&mut workspace, Message::Split(display_pane, Axis::Vertical));
        let terminal_pane = workspace.tiling.focus();
        assert_ne!(terminal_pane, display_pane);
        workspace.open_new_terminal(terminal_pane);
        let terminal_focused = |workspace: &Workspace| {
            workspace
                .active_tab()
                .and_then(|tab| tab.content().terminal())
                .is_some_and(Terminal::is_focused)
        };
        let display_has_keyboard = |workspace: &mut Workspace| {
            workspace
                .display_mut(display_tab)
                .is_some_and(|display| display.has_keyboard())
        };
        assert!(terminal_focused(&workspace));

        let click = workspace
            .display_mut(display_tab)
            .map(|display| display.click_message())
            .expect("display");
        assert!(Message::RemoteDisplay(click.clone()).claims_keyboard());
        send(&mut workspace, Message::RemoteDisplay(click));

        assert_eq!(
            workspace.tiling.focus(),
            display_pane,
            "the click focuses its tile"
        );
        assert!(display_has_keyboard(&mut workspace));
        send(&mut workspace, Message::Focus(terminal_pane));
        assert!(terminal_focused(&workspace));
        assert!(
            !display_has_keyboard(&mut workspace),
            "moving to another tile takes the keyboard from the display"
        );
    }

    /// A chrome that counts what reaches it.
    struct CountingChrome {
        updates: std::rc::Rc<std::cell::Cell<u32>>,
        gained: std::rc::Rc<std::cell::Cell<u32>>,
    }

    impl Chrome for CountingChrome {
        fn kind(&self) -> &str {
            "stub"
        }

        fn view<'a>(&'a self, display: &'a RemoteDisplay) -> Element<'a, Message> {
            display.view().map(Message::RemoteDisplay)
        }

        fn update(&mut self, _message: &ChromeMessage) -> Task<Message> {
            self.updates.set(self.updates.get() + 1);
            Task::none()
        }

        fn keyboard_gained(&mut self) -> Task<Message> {
            self.gained.set(self.gained.get() + 1);
            Task::none()
        }
    }

    /// A protocol's chrome shares the display routing of every remote display tab, gets
    /// its own messages, learns when the display takes the keyboard and names the tab in the
    /// saved layout.
    #[test]
    fn a_display_tab_chrome_gets_its_messages_and_the_keyboard_notice() {
        let mut workspace = empty();
        let tab = workspace.open_content(
            "desk",
            None,
            Content::RemoteDisplay(Box::new(RemoteDisplay::blank())),
        );
        let terminal = open(&mut workspace, "shell");
        let (updates, gained) = (
            std::rc::Rc::new(std::cell::Cell::new(0)),
            std::rc::Rc::new(std::cell::Cell::new(0)),
        );
        let chrome = || {
            Box::new(CountingChrome {
                updates: updates.clone(),
                gained: gained.clone(),
            })
        };
        assert!(
            !workspace.attach_chrome(terminal, chrome()),
            "terminals have none"
        );
        assert!(workspace.attach_chrome(tab, chrome()));
        assert!(workspace.display_tab_mut::<CountingChrome>(tab).is_some());
        let saved = format!("{:?}", SavedLayout::capture(&workspace.tiling));
        assert!(saved.contains("kind: \"stub\""), "{saved}");
        drop(workspace.view(TerminalTheme::default()));

        let (id, click) = {
            let display = workspace.display_mut(tab).expect("display");
            (display.id(), display.click_message())
        };
        send(&mut workspace, Message::RemoteDisplay(click.clone()));
        send(&mut workspace, Message::RemoteDisplay(click));
        assert_eq!(gained.get(), 1, "told once, when the keyboard was gained");
        let notices = workspace
            .take_events()
            .into_iter()
            .filter(|event| matches!(event, Event::KeyboardGained { tab: t } if *t == tab))
            .count();
        assert_eq!(notices, 1, "the host hears it once too");

        send(&mut workspace, Message::Chrome(ChromeMessage::new(id, ())));
        send(
            &mut workspace,
            Message::Chrome(ChromeMessage::new(id + 1000, ())),
        );
        assert_eq!(updates.get(), 1, "only the message for its display arrives");
    }

    #[test]
    fn splitting_leaves_the_new_tile_empty() {
        for how in ["message", "action"] {
            let mut workspace = empty();
            let pane = workspace.tiling.focus();

            send(
                &mut workspace,
                if how == "message" {
                    Message::Split(pane, Axis::Vertical)
                } else {
                    Message::Action(Action::Split(Axis::Vertical))
                },
            );

            let new = workspace.focused_pane();
            assert_ne!(new, pane, "{how}: the new tile is focused");
            assert_eq!(workspace.tile_count(), 2, "{how}");
            assert_eq!(workspace.tabs().count(), 0, "{how}");
            assert!(workspace.active_tab().is_none(), "{how}");
            assert_eq!(workspace.live_tracker().live(), 0, "{how}");
            assert_eq!(new_tab_controls(&workspace, new), 2, "{how}: empty view");
            assert_eq!(workspace.tiling.splits()[0].ratio, 0.5, "{how}");
        }
    }

    #[test]
    fn splitting_a_tile_with_a_tab_leaves_only_that_tab() {
        let mut workspace = empty();
        open(&mut workspace, "router");
        let pane = workspace.tiling.focus();

        send(&mut workspace, Message::Split(pane, Axis::Vertical));

        assert_eq!(workspace.tile_count(), 2);
        assert_eq!(workspace.tabs().count(), 1);
        let mut all = titles(&workspace).concat();
        all.sort();
        assert_eq!(all, ["router"], "no Terminal tab appears");
        assert_eq!(
            new_tab_controls(&workspace, pane),
            1,
            "the tab keeps its tile"
        );
    }

    #[test]
    fn closing_the_empty_split_tile_returns_to_the_original_tile() {
        let mut workspace = empty();
        open(&mut workspace, "router");
        let original = workspace.tiling.focus();
        send(&mut workspace, Message::Split(original, Axis::Vertical));
        let new = workspace.focused_pane();
        assert_ne!(new, original);

        send(&mut workspace, Message::CloseTile(new));

        assert_eq!(workspace.tile_count(), 1);
        assert_eq!(workspace.focused_pane(), original);
        assert_eq!(workspace.tabs().count(), 1);
    }

    #[test]
    fn dragging_a_divider_resizes_and_is_clamped() {
        let mut workspace = empty();
        let pane = workspace.tiling.focus();
        send(&mut workspace, Message::Split(pane, Axis::Vertical));
        let split = workspace.tiling.splits()[0].id;

        send(
            &mut workspace,
            Message::Resized(pane_grid::ResizeEvent { split, ratio: 0.8 }),
        );
        assert_eq!(workspace.tiling.splits()[0].ratio, 0.8);

        send(
            &mut workspace,
            Message::Resized(pane_grid::ResizeEvent { split, ratio: 0.0 }),
        );
        assert_eq!(workspace.tiling.splits()[0].ratio, tiling::MIN_RATIO);
    }

    #[test]
    fn maximizing_and_restoring_keeps_every_terminal_alive() {
        let mut workspace = with_terminals(3, 2);
        let tracker = workspace.live_tracker().clone();
        let before = titles(&workspace);
        let pane = workspace.tiling.focus();

        send(&mut workspace, Message::ToggleMaximize(pane));
        assert_eq!(workspace.tiling.maximized(), Some(pane));
        assert_eq!(tracker.live(), 6, "hidden tiles keep their terminals");
        drop(workspace.view(TerminalTheme::default()));

        send(&mut workspace, Message::ToggleMaximize(pane));
        assert_eq!(workspace.tiling.maximized(), None);
        assert_eq!(tracker.live(), 6);
        assert_eq!(titles(&workspace), before);
    }

    #[test]
    fn focus_shortcuts_move_between_tiles_and_tabs() {
        let mut workspace = empty();
        let left = workspace.tiling.focus();
        open(&mut workspace, "a");
        open(&mut workspace, "b");
        send(&mut workspace, Message::Split(left, Axis::Vertical));
        let right = workspace.tiling.focus();
        assert_ne!(left, right);

        send(
            &mut workspace,
            Message::Action(Action::Focus(Direction::Left)),
        );
        assert_eq!(workspace.tiling.focus(), left);
        send(&mut workspace, Message::Action(Action::PreviousTab));
        assert_eq!(workspace.active_tab().map(Tab::title), Some("a"));
        send(&mut workspace, Message::Action(Action::NextTab));
        assert_eq!(workspace.active_tab().map(Tab::title), Some("b"));
        send(
            &mut workspace,
            Message::Action(Action::Focus(Direction::Right)),
        );
        assert_eq!(workspace.tiling.focus(), right);
    }

    // ---- Persistence ----

    /// A workspace with two tiles, three tabs (one of an unknown kind),
    /// session keys and a moved divider.
    fn arranged(dir: &Path) -> Workspace {
        let mut workspace = empty();
        workspace.load_persisted(dir);
        let left = workspace.tiling.focus();
        workspace.open_content("router", Some("session-1".into()), placeholder());
        workspace.open_content("switch", Some("session-2".into()), placeholder());
        send(&mut workspace, Message::Split(left, Axis::Vertical));
        workspace.open_content("desk", None, Content::Placeholder { kind: "rdp".into() });
        let split = workspace.tiling.splits()[0].id;
        send(
            &mut workspace,
            Message::Resized(pane_grid::ResizeEvent { split, ratio: 0.3 }),
        );
        send(&mut workspace, Message::PersistTick);
        workspace
    }

    #[test]
    fn a_relaunch_offers_and_restores_the_same_tabs_tiles_and_bindings() {
        let dir = tempfile::tempdir().expect("tempdir");
        let before = arranged(dir.path());
        let expected = SavedLayout::capture(&before.tiling);
        assert_eq!(expected.tab_count(), 3);
        assert_eq!(expected.tile_count(), 2);

        let mut relaunched = Workspace::new(policy());
        relaunched.load_persisted(dir.path());
        assert!(
            relaunched.persistence.offer.is_some(),
            "the layout is offered"
        );
        drop(relaunched.view(TerminalTheme::default()));
        send(&mut relaunched, Message::RestoreAccepted);

        assert!(relaunched.persistence.offer.is_none());
        assert_eq!(SavedLayout::capture(&relaunched.tiling), expected);
        let sessions: Vec<Option<&str>> = relaunched.tabs().map(Tab::session).collect();
        assert!(sessions.contains(&Some("session-1")) && sessions.contains(&Some("session-2")));
        let kinds: Vec<&str> = relaunched.tabs().map(|tab| tab.content().kind()).collect();
        assert!(kinds.contains(&"rdp"), "unknown kinds become placeholders");
        assert!(relaunched.take_events().contains(&Event::LayoutRestored));
        assert_eq!(relaunched.tiling.splits()[0].ratio, 0.3);
    }

    #[test]
    fn rebinding_a_tab_moves_its_number_title_and_saved_key_and_keeps_its_content() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut workspace = empty();
        workspace.load_persisted(dir.path());
        let adhoc = workspace.open_content("quick", Some("quick:ssh:h:22".into()), placeholder());
        let saved = workspace.open_content("router", Some("session-1".into()), placeholder());
        let number = |workspace: &Workspace, id| {
            workspace
                .tabs()
                .find(|tab| tab.id() == id)
                .and_then(|tab| tab.number())
                .map(|badge| (badge.number, badge.of))
        };
        assert_eq!(number(&workspace, adhoc), None);

        assert!(workspace.rebind_tab_session(adhoc, "session-1".into(), "router"));

        assert_eq!(number(&workspace, adhoc), Some((2, 2)));
        assert_eq!(number(&workspace, saved), Some((1, 2)));
        let tab = workspace.tabs().find(|tab| tab.id() == adhoc).expect("tab");
        assert_eq!((tab.session(), tab.title()), (Some("session-1"), "router"));
        assert_eq!(tab.content().kind(), placeholder().kind());
        assert_eq!(workspace.live_tracker().live(), 2);
        let saved_keys = SavedLayout::capture(&workspace.tiling);
        let mut relaunched = Workspace::new(policy());
        relaunched.load_persisted(dir.path());
        send(&mut relaunched, Message::RestoreAccepted);
        assert_eq!(SavedLayout::capture(&relaunched.tiling), saved_keys);
        assert!(
            relaunched
                .tabs()
                .all(|tab| tab.session() == Some("session-1"))
        );
    }

    #[test]
    fn persist_now_writes_an_unchanged_layout_but_not_while_an_offer_is_open() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut workspace = arranged(dir.path());
        let file = dir.path().join("workspace-layout.toml");
        std::fs::remove_file(&file).expect("the layout was saved");

        workspace.persist();
        assert!(!file.exists(), "an unchanged layout is skipped");
        workspace.persist_now();
        assert!(
            file.exists(),
            "persist_now does not look at the change check"
        );

        std::fs::remove_file(&file).expect("saved again");
        workspace.persistence.offer = Some(SavedLayout::capture(&workspace.tiling));
        workspace.persist_now();
        assert!(!file.exists(), "the offer pause holds");
    }

    #[test]
    fn the_tiles_start_at_the_top_edge_when_there_is_no_banner() {
        use crate::panels::row_cues::paint::{render, rgb8};
        use crate::theme::Derived;

        let mut workspace = empty();
        open(&mut workspace, "only");
        assert!(workspace.banner().is_none());
        for app_theme in crate::theme::ThemeCatalog::builtin().themes() {
            let theme = app_theme.iced();
            let image = render(
                workspace.view(TerminalTheme::default()),
                &theme,
                iced::Size::new(300, 200),
                theme.palette().background,
            );

            assert_eq!(
                image.rgb(150, 0),
                rgb8(Derived::border(&theme)),
                "{}",
                app_theme.id
            );
        }
    }

    /// The restore offer is reached by Tab and answered with Enter or Space, and it never takes
    /// focus by itself: it is a question nobody asked in this session, and a terminal that has
    /// the keyboard keeps it.
    #[test]
    fn the_restore_offer_works_from_the_keyboard_and_does_not_take_focus() {
        use iced::keyboard::key::Named;

        use crate::panels::focus_probe::Probe;

        let dir = tempfile::tempdir().expect("tempdir");
        drop(arranged(dir.path()));
        let mut relaunched = Workspace::new(policy());
        relaunched.load_persisted(dir.path());

        for key in [Named::Enter, Named::Space] {
            let banner = relaunched.banner().expect("the offer is shown");
            let mut probe = Probe::new(banner);
            assert_eq!(probe.focused_position(), None, "the offer takes no focus");
            let pressed: Vec<String> = probe
                .activate_each(key)
                .into_iter()
                .map(|messages| format!("{messages:?}"))
                .collect();
            assert_eq!(
                pressed,
                ["[RestoreAccepted]", "[RestoreDismissed]"],
                "{key:?}"
            );
        }
    }

    #[test]
    fn dismissing_the_offer_starts_fresh_and_saves_the_fresh_layout() {
        let dir = tempfile::tempdir().expect("tempdir");
        drop(arranged(dir.path()));

        let mut relaunched = empty();
        relaunched.load_persisted(dir.path());
        open(&mut relaunched, "only");
        send(&mut relaunched, Message::RestoreDismissed);

        assert!(relaunched.persistence.offer.is_none());
        let saved = WorkspaceStore::open(dir.path())
            .expect("store")
            .load()
            .layout;
        assert_eq!(saved.map(|l| l.tab_count()), Some(1));
    }

    #[test]
    fn nothing_is_saved_while_the_offer_is_open() {
        let dir = tempfile::tempdir().expect("tempdir");
        drop(arranged(dir.path()));
        let on_disk = WorkspaceStore::open(dir.path())
            .expect("store")
            .load()
            .layout;

        let mut relaunched = empty();
        relaunched.load_persisted(dir.path());
        open(&mut relaunched, "new");
        let pane = relaunched.tiling.focus();
        send(&mut relaunched, Message::NewTab(pane));

        let after = WorkspaceStore::open(dir.path())
            .expect("store")
            .load()
            .layout;
        assert_eq!(
            after, on_disk,
            "the saved layout survives until the user decides"
        );
    }

    #[test]
    fn a_single_fresh_tab_is_not_worth_an_offer() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut first = empty();
        first.load_persisted(dir.path());
        open(&mut first, "only");
        assert!(
            WorkspaceStore::open(dir.path())
                .expect("store")
                .load()
                .layout
                .is_some()
        );

        let mut second = empty();
        second.load_persisted(dir.path());

        assert!(second.persistence.offer.is_none());
    }

    #[test]
    fn a_corrupt_layout_file_means_a_fresh_start_with_a_notice() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join("workspace-layout.toml"), "not [ toml").expect("write");

        let mut workspace = empty();
        workspace.load_persisted(dir.path());

        assert!(workspace.persistence.offer.is_none());
        assert!(workspace.notice().is_some());
        drop(workspace.view(TerminalTheme::default()));
        open(&mut workspace, "a");
        open(&mut workspace, "b");
        let saved = WorkspaceStore::open(dir.path())
            .expect("store")
            .load()
            .layout;
        assert_eq!(saved.map(|l| l.tab_count()), Some(2), "saving works again");
        assert!(
            workspace.notice().is_none(),
            "a good save clears the notice"
        );
    }

    #[test]
    fn divider_drags_are_saved_after_the_debounce_not_on_every_move() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut workspace = empty();
        workspace.load_persisted(dir.path());
        let pane = workspace.tiling.focus();
        send(&mut workspace, Message::Split(pane, Axis::Vertical));
        let split = workspace.tiling.splits()[0].id;
        let saved_ratio = || {
            let layout = WorkspaceStore::open(dir.path())
                .expect("store")
                .load()
                .layout;
            match layout.expect("saved").root {
                persist::SavedNode::Split { ratio, .. } => ratio,
                persist::SavedNode::Tile(_) => unreachable!("a split"),
            }
        };
        assert_eq!(saved_ratio(), 0.5);

        send(
            &mut workspace,
            Message::Resized(pane_grid::ResizeEvent { split, ratio: 0.7 }),
        );
        assert_eq!(saved_ratio(), 0.5, "not written on every pointer move");
        assert!(workspace.persistence.resize_dirty);

        send(&mut workspace, Message::PersistTick);
        assert_eq!(saved_ratio(), 0.7);
        assert!(!workspace.persistence.resize_dirty);
    }

    #[test]
    fn a_workspace_without_a_store_never_touches_the_disk() {
        let mut workspace = empty();
        open(&mut workspace, "a");
        open(&mut workspace, "b");
        assert!(workspace.persistence.store.is_none());
        assert!(workspace.persistence.saved.is_none());
    }

    // ---- Shortcuts ----

    fn press(key: Key, modifiers: Modifiers) -> keyboard::Event {
        keyboard::Event::KeyPressed {
            key: key.clone(),
            modified_key: key,
            physical_key: key::Physical::Unidentified(key::NativeCode::Unidentified),
            location: Location::Standard,
            modifiers,
            text: None,
            repeat: false,
        }
    }

    fn chord(letter: &str) -> Option<Action> {
        shortcut(&press(
            Key::Character(letter.into()),
            Modifiers::CTRL | Modifiers::SHIFT,
        ))
    }

    #[test]
    fn the_tab_and_tile_chords_map_to_their_actions() {
        assert_eq!(chord("t"), Some(Action::NewTab));
        assert_eq!(chord("T"), Some(Action::NewTab));
        assert_eq!(chord("w"), Some(Action::CloseTab));
        assert_eq!(chord("e"), Some(Action::Split(Axis::Vertical)));
        assert_eq!(chord("o"), Some(Action::Split(Axis::Horizontal)));
        assert_eq!(chord("x"), Some(Action::ToggleMaximize));
        assert_eq!(chord("l"), None, "Ctrl+Shift+L reaches the terminal");
        assert_eq!(chord("k"), Some(Action::DisplayKeyboard));
        assert_eq!(chord("K"), Some(Action::DisplayKeyboard));
        assert_eq!(chord("q"), None);
    }

    #[test]
    fn ctrl_tab_cycles_tabs_and_alt_shift_arrows_move_focus() {
        let tab = |modifiers| shortcut(&press(Key::Named(Named::Tab), modifiers));
        assert_eq!(tab(Modifiers::CTRL), Some(Action::NextTab));
        assert_eq!(
            tab(Modifiers::CTRL | Modifiers::SHIFT),
            Some(Action::PreviousTab)
        );
        assert_eq!(tab(Modifiers::empty()), None);

        let arrow = |named, modifiers| shortcut(&press(Key::Named(named), modifiers));
        let alt_shift = Modifiers::ALT | Modifiers::SHIFT;
        assert_eq!(
            arrow(Named::ArrowLeft, alt_shift),
            Some(Action::Focus(Direction::Left))
        );
        assert_eq!(
            arrow(Named::ArrowRight, alt_shift),
            Some(Action::Focus(Direction::Right))
        );
        assert_eq!(
            arrow(Named::ArrowUp, alt_shift),
            Some(Action::Focus(Direction::Up))
        );
        assert_eq!(
            arrow(Named::ArrowDown, alt_shift),
            Some(Action::Focus(Direction::Down))
        );
    }

    #[test]
    fn keys_the_panel_framework_owns_are_never_claimed() {
        let ctrl_alt = Modifiers::CTRL | Modifiers::ALT;
        for named in [
            Named::ArrowLeft,
            Named::ArrowRight,
            Named::ArrowDown,
            Named::ArrowUp,
        ] {
            assert_eq!(
                shortcut(&press(Key::Named(named), ctrl_alt)),
                None,
                "{named:?}"
            );
            assert_eq!(
                shortcut(&press(Key::Named(named), Modifiers::ALT)),
                None,
                "{named:?}"
            );
        }
        assert_eq!(
            shortcut(&press(Key::Named(Named::F6), Modifiers::empty())),
            None
        );
        assert_eq!(
            shortcut(&press(Key::Named(Named::F6), Modifiers::SHIFT)),
            None
        );
        assert_eq!(
            shortcut(&press(Key::Named(Named::Escape), Modifiers::empty())),
            None
        );
    }

    #[test]
    fn plain_typing_and_plain_ctrl_letters_reach_the_terminal() {
        assert_eq!(
            shortcut(&press(Key::Character("t".into()), Modifiers::empty())),
            None
        );
        assert_eq!(
            shortcut(&press(Key::Character("t".into()), Modifiers::CTRL)),
            None
        );
        assert_eq!(
            shortcut(&press(Key::Character("w".into()), Modifiers::CTRL)),
            None
        );
    }

    #[test]
    fn a_held_key_does_not_repeat_the_action() {
        let event = keyboard::Event::KeyPressed {
            key: Key::Character("t".into()),
            modified_key: Key::Character("t".into()),
            physical_key: key::Physical::Unidentified(key::NativeCode::Unidentified),
            location: Location::Standard,
            modifiers: Modifiers::CTRL | Modifiers::SHIFT,
            text: None,
            repeat: true,
        };
        assert_eq!(shortcut(&event), None);
    }

    #[test]
    fn every_view_state_builds() {
        let mut workspace = with_terminals(2, 2);
        drop(workspace.view(TerminalTheme::default()));
        let pane = workspace.tiling.focus();
        send(&mut workspace, Message::NewTab(pane));
        drop(workspace.view(TerminalTheme::default()));
        drop(workspace.subscription());
        let id = workspace.active_tab().map(Tab::id).expect("tab");
        send(&mut workspace, Message::TabPressed(pane, id));
        send(&mut workspace, Message::DragMoved(Point::new(0.0, 0.0)));
        send(&mut workspace, Message::DragMoved(Point::new(80.0, 0.0)));
        drop(workspace.view(TerminalTheme::default()));
        drop(workspace.subscription());
    }

    // ---- Multiple windows ----

    #[test]
    fn shutting_down_drops_every_tab_but_keeps_the_saved_layout() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut workspace = empty();
        workspace.load_persisted(dir.path());
        open(&mut workspace, "a");
        open(&mut workspace, "b");
        let tracker = workspace.live_tracker().clone();
        workspace.take_events();

        workspace.shut_down();
        open(&mut workspace, "after");

        assert_eq!(closed(&workspace.take_events()), 2);
        assert_eq!(tracker.live(), 1, "only the tab opened afterwards lives");
        let saved = WorkspaceStore::open(dir.path())
            .expect("store")
            .load()
            .layout;
        assert_eq!(
            saved.map(|l| l.tab_count()),
            Some(2),
            "the layout before the shutdown is still offered next launch"
        );
    }

    #[test]
    fn workspaces_sharing_a_tracker_count_a_moved_tab_once() {
        let tracker = LiveTracker::default();
        let mut first = Workspace::empty(policy(), tracker.clone());
        let mut second = Workspace::empty(policy(), tracker.clone());
        let id = open(&mut first, "moving");

        let detached = first.detach_tab(id).expect("detached");
        second.attach_tab(detached);

        assert_eq!(tracker.live(), 1);
        assert!(second.contains_tab(id) && !first.contains_tab(id));
        drop(second);
        assert_eq!(tracker.live(), 0);
    }

    #[test]
    fn a_focused_panel_takes_keyboard_focus_from_the_active_terminal() {
        let mut workspace = with_terminals(1, 2);
        let active = |workspace: &Workspace| {
            workspace
                .active_tab()
                .and_then(|tab| tab.content().terminal())
                .is_some_and(Terminal::is_focused)
        };
        assert!(active(&workspace));

        workspace.set_keyboard_focus(false);
        assert!(!active(&workspace));
        assert!(
            workspace
                .tabs()
                .filter_map(|tab| tab.content().terminal())
                .all(|terminal| !terminal.is_focused()),
            "no terminal takes keys while a panel has focus"
        );
        send(&mut workspace, Message::Action(Action::NextTab));
        assert!(!active(&workspace), "layout changes do not give it back");

        workspace.set_keyboard_focus(true);
        assert!(active(&workspace));
    }

    #[test]
    fn subscription_messages_name_their_window_except_the_drag_release() {
        let window = window::Id::unique();
        let status = event::Status::Ignored;
        let press = press(
            Key::Character("t".into()),
            Modifiers::CTRL | Modifiers::SHIFT,
        );

        let shortcut = key_event(iced::Event::Keyboard(press), status, window);
        assert!(matches!(
            shortcut,
            Some((Some(w), Message::Action(Action::NewTab))) if w == window
        ));
        let left = drag_event(iced::Event::Mouse(mouse::Event::CursorLeft), status, window);
        assert!(matches!(left, Some((Some(w), Message::DragCursorLeft(_))) if w == window));
        let release = drag_event(
            iced::Event::Mouse(mouse::Event::ButtonReleased(mouse::Button::Left)),
            status,
            window,
        );
        assert!(matches!(release, Some((None, Message::DragReleased))));
    }

    #[test]
    fn clicks_into_the_workspace_claim_the_keyboard() {
        let workspace = empty();
        let pane = workspace.tiling.focus();
        assert!(Message::Focus(pane).claims_keyboard());
        assert!(Message::TabPressed(pane, TabId::test(1)).claims_keyboard());
        assert!(!Message::PersistTick.claims_keyboard());
        assert!(!Message::Action(Action::NextTab).claims_keyboard());
    }

    // ---- Under a modal dialog ----

    use std::sync::{Arc, Mutex};

    use super::test_support::{close_tab_chord, deliver, enter, ime_commit, typed_x};
    use crate::dialogs;
    use crate::dialogs::keys::harness::Ui;
    use crate::widgets::terminal::InputSink;

    /// Records what a terminal would write to its session.
    #[derive(Clone, Default)]
    struct Sent(Arc<Mutex<Vec<u8>>>);

    impl Sent {
        fn bytes(&self) -> Vec<u8> {
            self.0.lock().expect("recorder").clone()
        }
    }

    impl InputSink for Sent {
        fn send(&mut self, bytes: &[u8]) {
            self.0.lock().expect("recorder").extend_from_slice(bytes);
        }
    }

    fn active_terminal_focused(workspace: &Workspace) -> bool {
        workspace
            .active_tab()
            .and_then(|tab| tab.content().terminal())
            .is_some_and(Terminal::is_focused)
    }

    /// Draws `workspace` (under a dialog that has no focused field when `modal`), sends
    /// `events` to it and hands every message it published back to it, as iced would.
    fn type_into(workspace: &mut Workspace, modal: bool, events: &[iced::Event]) {
        let messages = published(workspace, modal, events);
        for message in messages {
            send(workspace, message);
        }
    }

    fn published(workspace: &Workspace, modal: bool, events: &[iced::Event]) -> Vec<Message> {
        let view = workspace.view(TerminalTheme::default());
        let view = if modal {
            dialogs::modal(view, text("Trust this host key?").into())
        } else {
            view
        };
        Ui::new(view).send(events, None)
    }

    #[test]
    fn keys_and_ime_typed_under_a_modal_never_reach_the_session() {
        let mut workspace = with_terminals(1, 1);
        let tab = workspace.active_tab().map(Tab::id).expect("tab");
        let sent = Sent::default();
        workspace
            .terminal_mut(tab)
            .expect("terminal")
            .set_input_sink(Box::new(sent.clone()));
        // Typed just before the dialog appears, handled just after it: still in flight.
        let in_flight = published(&workspace, false, &[typed_x()]);
        assert!(
            in_flight.iter().any(|message| matches!(
                message,
                Message::Terminal(message) if message.carries_user_input()
            )),
            "the harness reaches the terminal"
        );

        workspace.set_modal(true);
        assert!(!workspace.has_keyboard_focus());
        assert!(!active_terminal_focused(&workspace));
        type_into(&mut workspace, true, &[typed_x(), enter(), ime_commit("x")]);
        for message in in_flight {
            send(&mut workspace, message);
        }
        assert_eq!(
            sent.bytes(),
            b"",
            "nothing typed under the dialog reached the session"
        );

        workspace.set_modal(false);
        assert!(
            active_terminal_focused(&workspace),
            "the terminal has the keyboard back without a click"
        );
        type_into(&mut workspace, false, &[typed_x(), ime_commit("y")]);
        assert_eq!(sent.bytes(), b"xy");
    }

    fn typed_with_connection(connection: ConnState, keys: &[iced::Event]) -> (Vec<Event>, Vec<u8>) {
        let mut workspace = with_terminals(1, 1);
        let tab = workspace.active_tab().map(Tab::id).expect("tab");
        let sent = Sent::default();
        workspace
            .terminal_mut(tab)
            .expect("terminal")
            .set_input_sink(Box::new(sent.clone()));
        workspace.set_tab_signals(|_| TabSignal {
            connection,
            prompting: false,
        });
        type_into(&mut workspace, false, keys);
        (workspace.take_events(), sent.bytes())
    }

    #[test]
    fn enter_in_a_disconnected_terminal_asks_to_reconnect_and_is_not_sent() {
        let (events, sent) = typed_with_connection(ConnState::Down, &[enter()]);
        assert!(
            matches!(events.as_slice(), [Event::ReconnectRequested { .. }]),
            "{events:?}"
        );
        assert_eq!(
            sent, b"",
            "the Enter never reaches the dead session's queue"
        );
    }

    #[test]
    fn other_keys_in_a_disconnected_terminal_are_not_a_reconnect() {
        let (events, _) = typed_with_connection(ConnState::Down, &[typed_x()]);
        assert!(events.is_empty(), "{events:?}");
    }

    #[test]
    fn enter_in_a_live_or_connecting_terminal_reaches_the_host() {
        for connection in [ConnState::Live, ConnState::Connecting, ConnState::Unknown] {
            let (events, sent) = typed_with_connection(connection, &[enter()]);
            assert!(events.is_empty(), "{connection:?}: {events:?}");
            assert_eq!(sent, b"\r", "{connection:?}");
        }
    }

    #[test]
    fn a_paste_into_a_disconnected_terminal_is_not_a_reconnect() {
        let mut workspace = with_terminals(1, 1);
        let tab = workspace.active_tab().map(Tab::id).expect("tab");
        workspace.set_tab_signals(|_| TabSignal {
            connection: ConnState::Down,
            prompting: false,
        });
        workspace
            .terminal_mut(tab)
            .expect("terminal")
            .paste("one\r");
        assert!(workspace.take_events().is_empty());
    }

    #[test]
    fn a_paste_in_any_tab_pauses_under_a_modal_and_resumes_after_it() {
        let mut workspace = with_terminals(1, 2);
        let tabs: Vec<TabId> = workspace.tabs().map(Tab::id).collect();
        let sent: Vec<Sent> = tabs.iter().map(|_| Sent::default()).collect();
        for (tab, sent) in tabs.iter().zip(&sent) {
            let terminal = workspace.terminal_mut(*tab).expect("terminal");
            terminal.set_input_sink(Box::new(sent.clone()));
        }
        workspace.set_modal(true);

        for tab in &tabs {
            workspace
                .terminal_mut(*tab)
                .expect("terminal")
                .paste("pasted");
        }
        assert!(
            sent.iter().all(|sent| sent.bytes().is_empty()),
            "neither the shown nor the background tab typed behind the dialog"
        );

        workspace.set_modal(false);
        assert!(sent.iter().all(|sent| sent.bytes() == b"pasted"));
    }

    #[test]
    fn shortcuts_and_the_prompt_escape_are_not_listened_for_under_a_modal() {
        let mut workspace = with_terminals(1, 2);
        let window = window::Id::unique();
        let escape = iced::Event::Keyboard(press(Key::Named(Named::Escape), Modifiers::empty()));
        let pane = workspace.focused_pane();
        let heard = |workspace: &Workspace| {
            deliver(
                workspace.subscription(),
                window,
                &[close_tab_chord(), escape.clone()],
            )
            .len()
        };
        assert_eq!(
            heard(&workspace),
            1,
            "only Ctrl+Shift+W without a drag or a prompt"
        );
        let _ = workspace.update(Message::NewTab(pane));
        assert_eq!(heard(&workspace), 2, "Ctrl+Shift+W and the prompt's Escape");

        workspace.set_modal(true);
        assert_eq!(heard(&workspace), 0);
        // A shortcut that was already on its way does nothing either.
        send(&mut workspace, Message::Action(Action::CloseTab));
        assert_eq!(workspace.tabs().count(), 2);
        send(&mut workspace, Message::Action(Action::NewTab));
        assert_eq!(workspace.tabs().count(), 2);

        workspace.set_modal(false);
        assert_eq!(heard(&workspace), 2);
        send(&mut workspace, Message::Action(Action::CloseTab));
        assert_eq!(workspace.tabs().count(), 1);
    }

    #[test]
    fn closing_the_modal_leaves_the_keyboard_with_a_focused_panel() {
        let mut workspace = with_terminals(2, 1);
        let focused_tile = workspace.focused_pane();
        workspace.set_keyboard_focus(false);
        workspace.set_modal(true);
        workspace.set_modal(false);
        assert!(!workspace.has_keyboard_focus(), "the panel still has it");
        assert!(!active_terminal_focused(&workspace));

        workspace.set_keyboard_focus(true);
        assert!(active_terminal_focused(&workspace));
        assert_eq!(workspace.focused_pane(), focused_tile, "the same tile");
    }

    #[test]
    fn a_remote_display_gives_up_the_keyboard_under_a_modal() {
        let mut workspace = empty();
        let tab = workspace.open_content(
            "desk",
            None,
            Content::RemoteDisplay(Box::new(RemoteDisplay::blank())),
        );
        let has_keyboard = |workspace: &mut Workspace| {
            workspace
                .display_mut(tab)
                .is_some_and(|display| display.has_keyboard())
        };
        let click = workspace
            .display_mut(tab)
            .map(|display| display.click_message())
            .expect("display");
        send(&mut workspace, Message::RemoteDisplay(click.clone()));
        assert!(has_keyboard(&mut workspace));

        workspace.set_modal(true);
        assert!(!has_keyboard(&mut workspace));
        send(&mut workspace, Message::RemoteDisplay(click));
        assert!(
            !has_keyboard(&mut workspace),
            "a click that reaches it under the dialog does not take the keyboard"
        );
    }

    // ---- Keyboard entry of a remote display ----

    /// A display tab with a counting chrome in the left tile and a terminal tile to its right
    /// (focused). Returns the workspace, the display tab, the display's tile and the
    /// terminal's tile.
    fn display_beside_terminal() -> (
        Workspace,
        TabId,
        Pane,
        Pane,
        std::rc::Rc<std::cell::Cell<u32>>,
    ) {
        let mut workspace = empty();
        let tab = workspace.open_content(
            "desk",
            None,
            Content::RemoteDisplay(Box::new(RemoteDisplay::blank())),
        );
        let gained = std::rc::Rc::new(std::cell::Cell::new(0));
        assert!(workspace.attach_chrome(
            tab,
            Box::new(CountingChrome {
                updates: std::rc::Rc::default(),
                gained: gained.clone(),
            })
        ));
        let display_pane = workspace.tiling.focus();
        send(&mut workspace, Message::Split(display_pane, Axis::Vertical));
        let terminal_pane = workspace.tiling.focus();
        assert_ne!(display_pane, terminal_pane);
        workspace.open_new_terminal(terminal_pane);
        (workspace, tab, display_pane, terminal_pane, gained)
    }

    fn display_holds_keyboard(workspace: &mut Workspace, tab: TabId) -> bool {
        workspace
            .display_mut(tab)
            .is_some_and(|display| display.has_keyboard())
    }

    /// Ctrl+Shift+K as the subscription turns it into messages (every window's listeners).
    fn claim_chord_messages(workspace: &Workspace) -> Vec<Message> {
        let chord = test_support::key_press(
            Key::Character("k".into()),
            Modifiers::CTRL | Modifiers::SHIFT,
            None,
        );
        deliver(workspace.subscription(), window::Id::unique(), &[chord])
            .into_iter()
            .map(|(_, message)| message)
            .collect()
    }

    fn input_event(tab: TabId, scancode: transitus_display::Scancode, pressed: bool) -> Event {
        Event::RemoteDisplay {
            tab,
            event: remote_display::Event::Input(vec![transitus_display::RemoteInputEvent::Key(
                transitus_display::KeyEvent {
                    scancode: Some(scancode),
                    text: None,
                    altgraph: false,
                    pressed,
                },
            )]),
        }
    }

    /// A keyboard-only user moves to the display tile, takes the keyboard with the chord the
    /// real subscription listens for, types, and gives it back with the same chord. Nothing is
    /// sent before the claim, the chrome hears of it once and everything held is released.
    #[test]
    fn ctrl_shift_k_takes_the_keyboard_for_the_focused_display_and_gives_it_back() {
        use transitus_display::{LocalInput, Scancode};

        let (mut workspace, tab, display_pane, _terminal, gained) = display_beside_terminal();
        send(&mut workspace, Message::Focus(display_pane));
        assert!(
            !display_holds_keyboard(&mut workspace, tab),
            "focus alone is not the keyboard"
        );
        let key = |workspace: &mut Workspace, scancode| {
            let display = workspace.display_mut(tab).expect("display");
            Message::RemoteDisplay(display.input_message(LocalInput::KeyPressed {
                scancode: Some(scancode),
                text: None,
                altgraph: false,
                repeat: false,
            }))
        };
        let early = key(&mut workspace, Scancode::ALT_LEFT);
        send(&mut workspace, early);
        assert_eq!(
            workspace.take_events(),
            [],
            "no keys are sent before the claim"
        );

        // The chord is heard, and claims the keyboard.
        let heard = claim_chord_messages(&workspace);
        assert!(matches!(
            heard[..],
            [Message::Action(Action::DisplayKeyboard)]
        ));
        assert!(
            heard[0].claims_keyboard(),
            "it takes the keyboard from a panel too"
        );
        for message in heard {
            send(&mut workspace, message);
        }
        assert!(display_holds_keyboard(&mut workspace, tab));
        assert_eq!(
            gained.get(),
            1,
            "the chrome hears of the claim like of a click"
        );
        assert_eq!(
            workspace.take_events(),
            [Event::KeyboardGained { tab }],
            "the host hears the claim, but the chord's own modifiers are not sent"
        );

        // Modifiers re-sync as they do after a click: the next report presses what is held.
        let shift = {
            let display = workspace.display_mut(tab).expect("display");
            Message::RemoteDisplay(display.input_message(LocalInput::Modifiers(
                transitus_display::Modifiers {
                    shift: true,
                    ..Default::default()
                },
            )))
        };
        send(&mut workspace, shift);
        assert_eq!(
            workspace.take_events(),
            [input_event(tab, Scancode::SHIFT_LEFT, true)]
        );

        // The same chord gives it back and lets go of what the remote side holds.
        for message in claim_chord_messages(&workspace) {
            send(&mut workspace, message);
        }
        assert!(!display_holds_keyboard(&mut workspace, tab));
        assert_eq!(
            workspace.take_events(),
            [input_event(tab, Scancode::SHIFT_LEFT, false)]
        );
        assert_eq!(gained.get(), 1);

        // And it can be taken again.
        for message in claim_chord_messages(&workspace) {
            send(&mut workspace, message);
        }
        assert!(display_holds_keyboard(&mut workspace, tab));
        assert_eq!(gained.get(), 2);
    }

    /// The other ways out keep working with a claimed display: moving to another tile releases
    /// it like a click elsewhere, and a focused panel (F6) takes the keyboard from it.
    #[test]
    fn a_claimed_display_releases_by_tile_focus_change_and_panel_focus() {
        use transitus_display::{LocalInput, Scancode};

        let (mut workspace, tab, display_pane, terminal_pane, _) = display_beside_terminal();
        send(&mut workspace, Message::Focus(display_pane));
        send(&mut workspace, Message::Action(Action::DisplayKeyboard));
        assert!(display_holds_keyboard(&mut workspace, tab));
        let ctrl = {
            let display = workspace.display_mut(tab).expect("display");
            Message::RemoteDisplay(display.input_message(LocalInput::KeyPressed {
                scancode: Some(Scancode::CONTROL_LEFT),
                text: None,
                altgraph: false,
                repeat: false,
            }))
        };
        send(&mut workspace, ctrl);
        workspace.take_events();

        send(&mut workspace, Message::Focus(terminal_pane));
        assert!(!display_holds_keyboard(&mut workspace, tab));
        assert_eq!(
            workspace.take_events(),
            [input_event(tab, Scancode::CONTROL_LEFT, false)],
            "a tile change lets go of the held key"
        );

        // Claim again, then a panel takes the keyboard (F6).
        send(&mut workspace, Message::Focus(display_pane));
        send(&mut workspace, Message::Action(Action::DisplayKeyboard));
        assert!(display_holds_keyboard(&mut workspace, tab));
        workspace.set_keyboard_focus(false);
        assert!(!display_holds_keyboard(&mut workspace, tab));
    }

    /// The window's focus return never reached the display (it was not drawn then), so it still
    /// believes the window inactive; the claim chord is typed into the active window and repairs it.
    #[test]
    fn the_claim_chord_recovers_a_display_whose_window_focus_return_was_missed() {
        let (mut workspace, tab, display_pane, _, _) = display_beside_terminal();
        send(&mut workspace, Message::Focus(display_pane));
        send(&mut workspace, Message::Action(Action::DisplayKeyboard));
        assert!(display_holds_keyboard(&mut workspace, tab));

        let lost = workspace
            .display_mut(tab)
            .expect("display")
            .window_focus_message(false);
        send(&mut workspace, Message::RemoteDisplay(lost));
        assert!(!display_holds_keyboard(&mut workspace, tab));

        send(&mut workspace, Message::Action(Action::DisplayKeyboard));
        assert!(display_holds_keyboard(&mut workspace, tab));
    }

    #[test]
    fn a_claim_on_a_suspended_display_logs_why_it_was_refused() {
        crate::session_lock::tests::Capture::global();
        let (mut workspace, tab, display_pane, _, _) = display_beside_terminal();
        send(&mut workspace, Message::Focus(display_pane));
        workspace
            .display_mut(tab)
            .expect("display")
            .set_suspended(true);

        send(&mut workspace, Message::Action(Action::DisplayKeyboard));

        assert!(!display_holds_keyboard(&mut workspace, tab));
        let logged = crate::session_lock::tests::Capture::global().logged();
        let refused: Vec<&str> = logged
            .lines()
            .filter(|line| {
                line.contains("display keyboard claim refused")
                    && line.contains(&format!("{tab:?}"))
            })
            .collect();
        assert_eq!(refused.len(), 1, "{refused:?}");
        assert!(refused[0].contains("suspended: true"), "{}", refused[0]);
    }

    /// From a focused panel the chord hands the keyboard to the display (the host moves the
    /// panel focus on `claims_keyboard`); on a terminal tile or under a dialog it does nothing.
    #[test]
    fn the_claim_chord_works_from_a_panel_and_does_nothing_on_a_terminal_or_under_a_modal() {
        let (mut workspace, tab, display_pane, terminal_pane, gained) = display_beside_terminal();
        send(&mut workspace, Message::Focus(display_pane));
        workspace.set_keyboard_focus(false);
        assert!(!workspace.has_keyboard_focus());
        send(&mut workspace, Message::Action(Action::DisplayKeyboard));
        assert!(workspace.has_keyboard_focus());
        assert!(display_holds_keyboard(&mut workspace, tab));
        assert_eq!(gained.get(), 1);

        // The chord again gives it back.
        send(&mut workspace, Message::Action(Action::DisplayKeyboard));
        assert!(!display_holds_keyboard(&mut workspace, tab));

        // A modal dialog owns the keyboard: the chord is dropped.
        workspace.set_modal(true);
        send(&mut workspace, Message::Action(Action::DisplayKeyboard));
        assert!(!display_holds_keyboard(&mut workspace, tab));
        assert_eq!(gained.get(), 1);
        workspace.set_modal(false);

        // A terminal tile: nothing to claim, nothing happens.
        send(&mut workspace, Message::Focus(terminal_pane));
        send(&mut workspace, Message::Action(Action::DisplayKeyboard));
        assert!(!display_holds_keyboard(&mut workspace, tab));
        assert!(active_terminal_focused(&workspace));
        assert_eq!(
            workspace.take_events(),
            [Event::KeyboardGained { tab }],
            "only the one claim above was reported"
        );
    }

    fn script_hold(elapsed: Duration) -> ScriptHold {
        ScriptHold {
            run: 1,
            script: "deploy.lua".to_owned(),
            fraction: None,
            message: None,
            elapsed,
            frame: 0,
            still: false,
            cancelling: false,
        }
    }

    fn input_locked(workspace: &mut Workspace, tab: TabId) -> bool {
        workspace
            .terminal_mut(tab)
            .is_some_and(|terminal| terminal.input_locked())
    }

    /// Keys typed just before the hold starts are handled after it; keys typed during it never
    /// reach the widget's sink either, and the Enter of a down session reconnects nothing.
    #[test]
    fn a_held_terminal_takes_no_input_and_gets_the_keyboard_back_when_let_go() {
        let mut workspace = with_terminals(1, 1);
        let tab = workspace.active_tab().map(Tab::id).expect("tab");
        let sent = Sent::default();
        workspace
            .terminal_mut(tab)
            .expect("terminal")
            .set_input_sink(Box::new(sent.clone()));
        workspace.set_tab_signals(|_| TabSignal {
            connection: ConnState::Down,
            prompting: false,
        });
        let in_flight = published(&workspace, false, &[enter(), typed_x(), ime_commit("x")]);
        assert!(!in_flight.is_empty(), "the harness reaches the terminal");

        let held = |id: TabId| (id == tab).then(|| script_hold(Duration::ZERO));
        assert!(workspace.set_tab_holds(held));
        assert!(!active_terminal_focused(&workspace));
        assert!(input_locked(&mut workspace, tab));
        for message in in_flight {
            send(&mut workspace, message);
        }
        type_into(
            &mut workspace,
            false,
            &[typed_x(), enter(), ime_commit("y")],
        );
        assert_eq!(
            sent.bytes(),
            b"",
            "nothing the user typed reached the session"
        );
        let events = workspace.take_events();
        assert!(
            !events
                .iter()
                .any(|event| matches!(event, Event::ReconnectRequested { .. })),
            "{events:?}"
        );

        // The hold's data follows every update; the lock only a change of the held tabs.
        let later = |id: TabId| (id == tab).then(|| script_hold(Duration::from_secs(5)));
        assert!(!workspace.set_tab_holds(later));
        assert_eq!(
            workspace
                .active_tab()
                .and_then(Tab::hold)
                .map(|hold| hold.elapsed),
            Some(Duration::from_secs(5))
        );

        assert!(workspace.set_tab_holds(|_| None));
        assert!(!input_locked(&mut workspace, tab));
        assert!(
            active_terminal_focused(&workspace),
            "the keyboard comes back without a click"
        );
        workspace.set_tab_signals(|_| TabSignal::default());
        type_into(&mut workspace, false, &[typed_x()]);
        assert_eq!(sent.bytes(), b"x");
    }

    #[test]
    fn a_hold_on_a_background_tab_leaves_the_active_tab_and_its_keyboard() {
        let mut workspace = with_terminals(1, 2);
        let active = workspace.active_tab().map(Tab::id).expect("tab");
        let background = workspace
            .tabs()
            .map(Tab::id)
            .find(|id| *id != active)
            .expect("a second tab");

        assert!(
            workspace.set_tab_holds(|id| (id == background).then(|| script_hold(Duration::ZERO)))
        );

        assert_eq!(workspace.active_tab().map(Tab::id), Some(active));
        assert!(active_terminal_focused(&workspace));
        assert!(input_locked(&mut workspace, background));
        assert!(!input_locked(&mut workspace, active));
    }

    #[test]
    fn a_held_display_is_suspended_releases_its_keys_once_and_resumes_after() {
        use transitus_display::{LocalInput, Scancode};

        let (mut workspace, tab, display_pane, _, _) = display_beside_terminal();
        send(&mut workspace, Message::Focus(display_pane));
        send(&mut workspace, Message::Action(Action::DisplayKeyboard));
        let display = workspace.display_mut(tab).expect("display");
        let press = display.input_message(LocalInput::KeyPressed {
            scancode: Some(Scancode::ALT_LEFT),
            text: None,
            altgraph: false,
            repeat: false,
        });
        send(&mut workspace, Message::RemoteDisplay(press));
        workspace.take_events();

        let held = |id: TabId| (id == tab).then(|| script_hold(Duration::ZERO));
        assert!(workspace.set_tab_holds(held));
        let events = workspace.take_events();
        assert!(
            matches!(
                events.as_slice(),
                [Event::RemoteDisplay { tab: released, event: remote_display::Event::Input(_) }]
                    if *released == tab
            ),
            "the held key is let go once: {events:?}"
        );
        assert!(!display_holds_keyboard(&mut workspace, tab));
        assert!(!workspace.set_tab_holds(held));
        assert_eq!(
            workspace.take_events(),
            [],
            "an unchanged hold settles nothing"
        );

        send(&mut workspace, Message::Action(Action::DisplayKeyboard));
        assert!(
            !display_holds_keyboard(&mut workspace, tab),
            "the claim is refused"
        );

        assert!(workspace.set_tab_holds(|_| None));
        assert!(
            !workspace
                .display_mut(tab)
                .expect("display")
                .keyboard_state()
                .suspended
        );
        assert!(
            !display_holds_keyboard(&mut workspace, tab),
            "not claimed back"
        );
        send(&mut workspace, Message::Action(Action::DisplayKeyboard));
        assert!(display_holds_keyboard(&mut workspace, tab));
    }

    #[test]
    fn a_display_suspended_by_something_else_stays_so_after_a_hold() {
        let (mut workspace, tab, _, _, _) = display_beside_terminal();
        let _ = workspace
            .display_mut(tab)
            .expect("display")
            .set_suspended(true);

        assert!(workspace.set_tab_holds(|id| (id == tab).then(|| script_hold(Duration::ZERO))));
        assert!(workspace.set_tab_holds(|_| None));

        assert!(
            workspace
                .display_mut(tab)
                .expect("display")
                .keyboard_state()
                .suspended
        );
    }

    /// Points all over the body of a lone tile: on the card, on the scrim around it, near the
    /// corners.
    const BODY_POINTS: [Point; 4] = [
        Point::new(450.0, 380.0),
        Point::new(30.0, 120.0),
        Point::new(860.0, 660.0),
        Point::new(450.0, 640.0),
    ];

    #[test]
    fn a_held_tile_shows_the_card_and_no_press_in_its_body_reaches_the_terminal() {
        use crate::panels::focus_probe::Probe;
        use crate::widgets::annotated::probe::collect;

        let mut workspace = with_terminals(1, 1);
        let tab = workspace.active_tab().map(Tab::id).expect("tab");
        workspace.set_keyboard_focus(false);
        let hold = script_hold(Duration::from_secs(3));
        workspace.set_tab_holds(|id| (id == tab).then(|| hold.clone()));
        assert_eq!(
            collect::<ScriptHold, Message>(workspace.view(TerminalTheme::default())),
            [hold]
        );

        let mut probe = Probe::new(workspace.view(TerminalTheme::default()));
        for at in BODY_POINTS {
            assert_eq!(
                probe.interaction_at(at),
                mouse::Interaction::Idle,
                "{at:?}: the scrim covers the body"
            );
            let messages = probe.send_at(
                &[
                    button_press(mouse::Button::Left),
                    iced::Event::Mouse(mouse::Event::ButtonReleased(mouse::Button::Left)),
                ],
                at,
            );
            assert!(
                !messages
                    .iter()
                    .any(|message| matches!(message, Message::Terminal(_))),
                "{at:?}: {messages:?}"
            );
        }
    }

    #[test]
    fn cancel_on_the_card_is_reached_by_tab_never_focused_alone_and_reports_the_tab() {
        use crate::panels::focus_probe::{Probe, named};

        let mut workspace = with_terminals(1, 1);
        let tab = workspace.active_tab().map(Tab::id).expect("tab");
        workspace.set_tab_holds(|id| (id == tab).then(|| script_hold(Duration::ZERO)));
        let cancel = named(tiling::cancel_id(tab));

        let mut probe = Probe::new(workspace.view(TerminalTheme::default()));
        assert_eq!(probe.focused(), None, "the card takes no focus on its own");
        let mut visited = Vec::new();
        for _ in 0..probe.focusable_count() {
            probe.apply(iced::widget::operation::focus_next::<()>());
            visited.push(probe.focused());
            if visited.last() == Some(&Some(cancel.clone())) {
                break;
            }
        }
        assert_eq!(
            visited.last(),
            Some(&Some(cancel.clone())),
            "Tab reaches Cancel script: {visited:?}"
        );
        let pressed = probe.tap(Named::Enter);
        assert!(
            matches!(pressed.as_slice(), [Message::CancelHold(id)] if *id == tab),
            "{pressed:?}"
        );
        drop(probe);
        for message in pressed {
            send(&mut workspace, message);
        }
        assert_eq!(workspace.take_events(), [Event::CancelHold { tab }]);
    }
}
