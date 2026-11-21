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

    /// Opens a tab holding `terminal` in the focused tile and makes it active. `title`
    /// defaults to the session name; `session` is an opaque key stored with the tab.
    #[cfg(any(test, feature = "screenshots"))]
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

    #[cfg(test)]
    pub fn incoming_drop(&self) -> bool {
        self.incoming_drop
    }

    /// Shows `label` while the tab dragged out of this window would land somewhere if released
    /// now, the words saying where; `None` shows nothing. Cleared when the drag ends.
    pub fn set_outgoing_drop(&mut self, label: Option<String>) {
        self.outgoing_drop = label;
    }

    #[cfg(test)]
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
    #[cfg(test)]
    pub fn escape_policy(&self) -> &SharedEscapePolicy {
        &self.escape_policy
    }

    /// The tile that has focus (it always exists).
    #[cfg(any(test, feature = "screenshots"))]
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
            #[cfg(any(test, feature = "screenshots"))]
            Message::Split(pane, axis) => self.split(pane, axis),
            #[cfg(test)]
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
    #[cfg(test)]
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
