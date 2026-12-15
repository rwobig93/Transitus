//! The dockable panel framework: left and bottom panel slots around the workspace.
//!
//! The framework hosts panels; it knows nothing about any specific panel (session tree, command
//! panel, button bars, SFTP). A panel is a type that implements [`PanelHost`] and is registered
//! with [`Panels::register`]. The framework owns everything around the panel's content: the
//! header, pin and collapse buttons, the edge tabs, the auto-hide overlay, resizing, keyboard
//! shortcuts and persistence of the layout.
//!
//! # How a panel registers (the contract)
//!
//! 1. Write a struct holding the panel's state, with its own `Message` enum and `update`
//!    method, exactly as any other feature (see `app.rs`).
//! 2. Implement [`PanelHost<crate::app::Message>`](PanelHost) for it:
//!    [`id`](PanelHost::id) (stable and unique; for a per-session panel derive it from the
//!    session), [`title`](PanelHost::title) and [`icon`](PanelHost::icon) (both from
//!    `strings/`), [`slots`](PanelHost::slots) (the slots the panel may live in) and
//!    [`view`](PanelHost::view). `view` returns the panel's own content already mapped to the
//!    app message, for example `column![...].map(Message::SessionTree)`, so panel messages take
//!    the normal route through `App::update`.
//! 3. Register it once, in `App::with_parts`, after the `Panels` field exists:
//!    `panels.register(SessionTree::new(), Slot::Left)`. The slot must be one of the panel's
//!    [`slots`](PanelHost::slots); a left panel starts pinned and expanded and a bottom panel
//!    as a closed drawer tab, unless the saved layout says otherwise.
//! 4. Route the panel's own messages to it from `App::update` with
//!    `self.panels.host_mut::<SessionTree>(&id)`, which returns the concrete panel so its
//!    `update` can run. Panels may be registered and [`unregistered`](Panels::unregister) at
//!    any time, which is how a panel per session works; saved preferences are kept by id.
//!
//! The optional hooks [`PanelHost::visibility_changed`] and [`PanelHost::focus_changed`] tell a
//! panel when it becomes visible or hidden (docked, open as the drawer, or shown as the overlay)
//! and when it gains
//! or loses focus. They run after each framework message and once from [`Panels::sync`], which
//! `App::boot` calls so panels that start visible hear about it. A hook may return a `Task`,
//! for example to focus a text input. A panel that can take keyboard input implements
//! `focus_changed(true)` with an `operation::focus` on its first control (give it an `Id`), or F6
//! would leave no widget focused. Losing focus needs no task: `sync` unfocuses every widget
//! itself when a panel loses focus (so a text field does not keep the keys the workspace is
//! meant to get) and runs that before the next panel's `focus_changed(true)` task. The framework
//! marks the focused panel with a `>` before the title (`ui::DrawerHeader`).
//!
//! # What the framework guarantees
//!
//! - Left panels: pinned panels take layout space; unpinned ones auto-hide to an edge tab and
//!   slide in over the workspace without moving it (see [`dock`]). A left slot with no docked
//!   panel shrinks to a thin edge strip of tabs.
//! - An unpinned left panel opens as an overlay when the pointer reaches its edge tab (the
//!   default; the slot can be set to open on a click instead, see [`state::OpenOn`]), without
//!   taking focus (so it never steals the terminal's keys), and closes when the pointer leaves
//!   it. Pressing inside the overlay, F6 or clicking its tab focuses it, and then it stays
//!   until Escape, a click outside or focus moving on. [`PanelHost::keeps_open`] holds it open
//!   while a drag or a menu needs it, and a divider drag never closes it. The overlay is
//!   resized by the same divider as the docked area. Hover is mouse-only: F6 and Escape do
//!   everything it does.
//! - Bottom panels (the Extensibility drawer: Send to sessions, button bars, scripts and the
//!   SFTP panels) are tabs in a strip along the bottom that is always shown, titles included.
//!   They have no pin and are never docked: the open one, the *drawer*, floats over the
//!   workspace above the strip like an unpinned left overlay and never resizes it. It opens
//!   when its tab is clicked (with focus; the default), or, if the slot is set to hover, when
//!   the pointer reaches its tab (without focus, and the drawer follows the pointer to
//!   another tab), and closes by the same rules as
//!   the left overlay: the pointer leaving a drawer it opened, Escape, a click outside, focus
//!   moving on, a second click on its tab or its close button. A press inside it, F6 or a
//!   click on its tab makes it stay. A drawer opened from code ([`Panels::open_drawer`]) has no
//!   focus and stays until one of those. The active tab is filled and underlined
//!   with a bar, not only by its color. The drawer's height is resized like a slot and remembered.
//! - A press on blank space inside a panel, or the main window losing focus to another
//!   application, *blurs* the panels ([`Panels::blur`], [`BlurCause`]): highlights that only say
//!   where the user was go (the open tab is drawn plain, the active one stays lit, each panel
//!   drops its own through [`PanelHost::blur`]), a hover-opened overlay closes, and the empty click also
//!   closes a click-opened overlay it did not land in. Losing window focus keeps a click-opened
//!   drawer open and takes the keyboard from the panels.
//! - Pin, collapse, slot visibility and sizes are saved to the config directory (see [`state`])
//!   and restored at startup; a missing or corrupt file means the defaults. An open overlay,
//!   the drawer included, is not saved.
//!
//! # Shortcuts
//!
//! | Keys | Action |
//! |------|--------|
//! | Ctrl+Alt+Left | Show or hide the left slot (its strip stays) |
//! | Ctrl+Alt+Down | Close the open bottom drawer, or open and focus the one last used |
//! | F6, Shift+F6 | Move focus to the next or previous panel (the session tree, then each bottom panel, which opens as the drawer), and out to the workspace |
//! | Tab, Shift+Tab | While a panel has focus (not the workspace): move focus to the next or previous field, see `dialogs::focus` |
//! | Ctrl+Alt+Shift+Left, Right | Move the divider of the focused, docked panel's left slot: it grows towards the right and shrinks towards the left |
//! | Ctrl+Alt+Shift+Up, Down | The same for the focused drawer: Up grows it, Down shrinks it |
//! | Escape | Close the overlay, the bottom drawer included, and return focus to the workspace |
//!
//! A resize step is [`RESIZE_STEP`] logical pixels, clamped like a drag, and acts on the slot of
//! the panel F6 focused (a left panel that is only an overlay has no divider; the drawer has).
//! The chords of the
//! toolbar and status bar (Settings, Workspace, Profile editors, Reconnect, Disconnect, SFTP)
//! are in `chrome_keys`.

// The button bar panel.
pub mod button_bar_panel;
pub mod button_gate;
pub mod dock;
pub mod session_tree;
// The Open SFTP tab of the Extensibility drawer.
pub mod sftp_launcher;
// The per-session SFTP browser and transfer queue.
pub mod sftp_panel;
pub mod state;
// The multi-session send panel.
pub mod command_panel;
// The tabs the send panel and button bars write to.
#[cfg(test)]
pub(crate) mod focus_probe;
mod press_observer;
pub(crate) mod row_cues;
pub(crate) mod send_fit;
pub mod send_sink;
pub(crate) mod send_text;
mod view;

use std::any::Any;
use std::collections::BTreeSet;
use std::fmt;
use std::path::Path;

use iced::keyboard::key::Named;
use iced::keyboard::{self, Key};
use iced::{Element, Point, Subscription, Task, event, mouse, window};

use dock::{CloseOverlay, Dock, DockError};
use state::{FileSplitPrefs, FolderMode, LayoutStore, OpenOn, PanelLayout, ViewItem, ViewPrefs};

use crate::strings;
use crate::widgets::focus_ops::unfocus_all;
use crate::windows::FromWindow;

/// A side of the workspace that hosts panels.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Slot {
    Left,
    Bottom,
}

impl Slot {
    pub const ALL: [Slot; 2] = [Slot::Left, Slot::Bottom];

    /// Size of a slot's docked area the first time the app runs.
    pub const fn default_size(self) -> f32 {
        match self {
            Slot::Left => 220.0,
            Slot::Bottom => 140.0,
        }
    }

    pub const fn min_size(self) -> f32 {
        match self {
            Slot::Left => 120.0,
            Slot::Bottom => 80.0,
        }
    }

    pub const fn max_size(self) -> f32 {
        match self {
            Slot::Left => 640.0,
            Slot::Bottom => 480.0,
        }
    }

    /// Puts `size` into this slot's bounds; a value that is not a positive finite number
    /// becomes the default size.
    pub fn clamp_size(self, size: f32) -> f32 {
        if size.is_finite() && size > 0.0 {
            size.clamp(self.min_size(), self.max_size())
        } else {
            self.default_size()
        }
    }

    /// The component of a pointer position along the axis this slot resizes on.
    fn resize_axis(self, position: Point) -> f32 {
        match self {
            Slot::Left => position.x,
            Slot::Bottom => position.y,
        }
    }

    /// How moving the slot's divider towards `heading` changes its size: `1.0` grows it, `-1.0`
    /// shrinks it, `None` when the divider does not move that way (the left slot's divider moves
    /// left and right only, the bottom slot's up and down). Matches the drag: a left slot grows
    /// as its divider moves right, the bottom slot as its divider moves up.
    fn resize_sign(self, heading: Heading) -> Option<f32> {
        match (self, heading) {
            (Slot::Left, Heading::Right) => Some(1.0),
            (Slot::Left, Heading::Left) => Some(-1.0),
            (Slot::Bottom, Heading::Up) => Some(1.0),
            (Slot::Bottom, Heading::Down) => Some(-1.0),
            _ => None,
        }
    }
}

/// The way a slot's divider is moved from the keyboard (the arrow key pressed).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Heading {
    Left,
    Right,
    Up,
    Down,
}

/// How far one key press moves a slot's divider, in logical pixels.
pub const RESIZE_STEP: f32 = 24.0;

/// A stable, unique panel identifier, also the key of the panel's saved preferences.
#[derive(
    Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
#[serde(transparent)]
pub struct PanelId(String);

impl PanelId {
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for PanelId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// How the bottom strip lays out a panel's [quick actions](PanelHost::quick_actions).
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum QuickLayout {
    /// The actions keep their own width and scroll sideways when they do not fit.
    Scroll,
    /// The actions get all the free width of the strip, so a child may fill it; below `min_width`
    /// they keep that width and scroll instead.
    Fill { min_width: f32 },
}

/// What dismissed visual focus (see [`Panels::blur`]). The two differ in what stays: an empty
/// click also drops a selection and closes a click-opened drawer, a window losing focus keeps
/// both for when the user comes back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlurCause {
    /// A press on blank space inside a panel that nothing there took.
    EmptyClick,
    /// The main window lost focus to another application.
    WindowUnfocus,
}

/// What a panel provides to be hosted; see the module docs. `M` is the app's message type.
pub trait PanelHost<M: 'static>: Any {
    /// Stable and unique among registered panels.
    fn id(&self) -> PanelId;

    /// The key under which a bottom drawer's height is remembered. Panels that share a key share
    /// one size; the default is the panel's own id.
    fn size_key(&self) -> String {
        self.id().as_str().to_owned()
    }

    /// The name shown in the panel header and in tab tooltips. Comes from `strings/`.
    fn title(&self) -> &str;

    /// A one or two character label for the panel's edge tab. Comes from `strings/`.
    fn icon(&self) -> &str;

    /// The slots this panel may be registered in.
    fn slots(&self) -> &[Slot];

    /// The panel content, already mapped to the app message.
    fn view(&self) -> Element<'_, M>;

    /// A question the panel is waiting on, drawn as a blocking popup over the whole window
    /// instead of inside the panel (see [`Panels::overlay_popup`]). The panel keeps the pending
    /// state and returns the popup while it is open; it focuses the popup itself with
    /// [`popup::focus`](crate::dialogs::popup::focus) when it opens.
    fn popup(&self) -> Option<Element<'_, M>> {
        None
    }

    /// Controls for the bottom strip, shown to the right of the tabs while this panel's tab is the
    /// active one, whether the drawer is open or not. Strip-height content already mapped to the
    /// app message; it must not reuse a widget `Id` that [`view`](Self::view) also uses, because
    /// both can be on screen at once.
    fn quick_actions(&self) -> Option<Element<'_, M>> {
        None
    }

    /// How the strip lays out the [quick actions](Self::quick_actions).
    fn quick_layout(&self) -> QuickLayout {
        QuickLayout::Scroll
    }

    /// Controls drawn in the panel header right after the title, in the left and the bottom
    /// slot alike. They must not reuse a widget `Id` that [`view`](Self::view) also uses, because
    /// both are on screen at once.
    fn header_actions(&self) -> Option<Element<'_, M>> {
        None
    }

    /// The panel became visible or hidden. Hidden means neither docked nor shown as the
    /// overlay, so a hidden panel can pause work that only feeds its own view.
    fn visibility_changed(&mut self, _visible: bool) -> Task<M> {
        Task::none()
    }

    /// The panel gained or lost focus.
    fn focus_changed(&mut self, _focused: bool) -> Task<M> {
        Task::none()
    }

    /// Visual focus was dismissed (see [`Panels::blur`]): drop the highlights that only say where
    /// the user was, such as a current row or an open menu. Focused text fields need nothing
    /// here: the framework unfocuses them.
    fn blur(&mut self, _cause: BlurCause) -> Task<M> {
        Task::none()
    }

    /// The panel is busy with something that must survive the pointer leaving it (a row drag, an
    /// open context menu), so an overlay the pointer opened stays open.
    fn keeps_open(&self) -> bool {
        false
    }

    /// The panel draws its own pin button in its content, so the dock header leaves it out.
    /// Such a panel is told the dock's pinned state through [`pinned_changed`](Self::pinned_changed)
    /// and asks for a change with [`Message::TogglePinned`].
    fn owns_pin(&self) -> bool {
        false
    }

    /// The dock's pinned state of a panel that [owns its pin](Self::owns_pin): called on every
    /// [`Panels::sync`], including the first one after the saved layout was applied.
    fn pinned_changed(&mut self, _pinned: bool) {}

    /// The panel offers the header toggle that closes the drawer after an action in it (see
    /// [`Panels::action_done`]). Only bottom panels have a drawer to close.
    fn offers_close_on_action(&self) -> bool {
        false
    }
}

/// Why [`Panels::register`] refused a panel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RegisterError {
    /// A panel with this id is already registered.
    Duplicate(PanelId),
    /// The panel does not list the requested slot in [`PanelHost::slots`].
    SlotNotAllowed { id: PanelId, slot: Slot },
}

impl fmt::Display for RegisterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Duplicate(id) => write!(f, "panel `{id}` is already registered"),
            Self::SlotNotAllowed { id, slot } => {
                write!(f, "panel `{id}` cannot be placed in the {slot:?} slot")
            }
        }
    }
}

impl std::error::Error for RegisterError {}

/// Framework events, produced by the panel chrome and the shortcuts.
#[derive(Clone, Debug)]
pub enum Message {
    /// An edge tab was clicked.
    TabClicked(PanelId),
    /// A bottom tab was right-clicked: it becomes the active one without opening the drawer.
    TabActivated(PanelId),
    /// The pin button of a panel header was clicked.
    TogglePinned(PanelId),
    /// The collapse button of a panel header was clicked.
    ToggleCollapsed(PanelId),
    /// The close button of the drawer's header was clicked.
    CloseDrawer,
    /// The expand button of the drawer's header was clicked.
    ToggleExpanded(PanelId),
    /// A slot's visibility shortcut was pressed.
    ToggleSlot(Slot),
    /// The overlay's backdrop was clicked or Escape was pressed.
    DismissOverlay,
    /// The pointer reached the edge tab of an auto-hide panel.
    TabHovered(PanelId),
    /// The pointer left the overlay for the backdrop around it.
    OverlayLeft,
    /// The pointer was pressed inside the overlay panel.
    PanelPressed(PanelId),
    /// The pointer was pressed on blank space inside a panel: nothing in it took the press.
    EmptyPressed(PanelId),
    FocusNext,
    FocusPrevious,
    /// A resize handle was pressed.
    ResizeStarted(Slot),
    /// The pointer moved while a resize was in progress.
    PointerMoved(Point),
    /// The pointer button was released while a resize was in progress.
    ResizeEnded,
    /// The resize shortcut moved the divider of the focused panel's slot by [`RESIZE_STEP`].
    ResizeDivider(Heading),
    /// The View menu showed or hid a part of the window.
    ToggleView(ViewItem),
    /// The Close on action toggle of a drawer header was switched.
    ToggleCloseOnAction(PanelId),
    /// A field of the bottom strip's quick actions gained or lost keyboard focus.
    QuickFocused(bool),
}

/// The panels of the main window: the registered hosts plus the dock state around them.
pub struct Panels<M: Send + 'static> {
    hosts: Vec<Box<dyn PanelHost<M>>>,
    dock: Dock,
    store: Option<LayoutStore>,
    /// The layout as last written (or loaded), to skip saves when nothing changed.
    saved: PanelLayout,
    notice: Option<String>,
    /// What the hooks last reported, so `sync` only sends changes.
    notified_visible: BTreeSet<PanelId>,
    notified_focus: Option<PanelId>,
    /// The panel that just took focus from a pointer press or an edit: one of its controls
    /// already holds the cursor, so `sync` sends it no focus hook and unfocuses nothing.
    claimed_focus: Option<PanelId>,
    /// A control of the bottom strip's quick actions holds the keyboard. The strip is no dock
    /// panel, so the dock's focus does not say it.
    quick_focused: bool,
}

impl<M: Send + 'static> Default for Panels<M> {
    fn default() -> Self {
        Self {
            hosts: Vec::new(),
            dock: Dock::default(),
            store: None,
            saved: PanelLayout::default(),
            notice: None,
            notified_visible: BTreeSet::new(),
            notified_focus: None,
            claimed_focus: None,
            quick_focused: false,
        }
    }
}

impl<M: Send + 'static> Panels<M> {
    /// Loads the saved layout from `config_dir` and starts saving changes there. Never fails: a
    /// missing file is the first run, and an unreadable one leaves the defaults with a
    /// [`notice`](Self::notice). Panels registered earlier pick up the loaded flags.
    pub fn load_persisted(&mut self, config_dir: &Path) {
        match LayoutStore::open(config_dir) {
            Ok(store) => {
                let mut outcome = store.load();
                let registered = self.hosts.iter().map(|host| host.id()).collect();
                outcome.layout.prune_unregistered(&registered);
                self.dock.apply_layout(outcome.layout);
                self.saved = self.dock.layout().clone();
                self.notice = outcome.notice;
                self.store = Some(store);
            }
            Err(err) => {
                tracing::warn!(error = %err, "panel layout cannot be stored");
                self.notice = Some(strings::panel_layout_unavailable(&err.to_string()));
            }
        }
    }

    /// A problem with the saved layout to show the user, if there is one.
    pub fn notice(&self) -> Option<&str> {
        self.notice.as_deref()
    }

    /// Registers `host` in `slot`.
    pub fn register(
        &mut self,
        host: impl PanelHost<M> + 'static,
        slot: Slot,
    ) -> Result<(), RegisterError> {
        let id = host.id();
        if !host.slots().contains(&slot) {
            return Err(RegisterError::SlotNotAllowed { id, slot });
        }
        self.dock
            .register(id, slot, host.size_key())
            .map_err(|DockError::Duplicate(id)| RegisterError::Duplicate(id))?;
        self.hosts.push(Box::new(host));
        Ok(())
    }

    /// Removes a panel. Its saved preferences are kept for when it registers again.
    #[allow(
        dead_code,
        reason = "API for panels registered later (per-session panels)"
    )]
    pub fn unregister(&mut self, id: &PanelId) {
        self.hosts.retain(|host| host.id() != *id);
        self.dock.unregister(id);
    }

    /// Drops the saved preferences of `id`, for a per-session panel that closed for good.
    pub fn forget(&mut self, id: &PanelId) {
        self.dock.forget(id);
        self.persist();
    }

    /// The registered panel `id` as its concrete type, or `None` if there is no such panel or
    /// it has another type.
    pub fn host<T: PanelHost<M>>(&self, id: &PanelId) -> Option<&T> {
        let host: &dyn Any = self.hosts.iter().find(|host| host.id() == *id)?.as_ref();
        host.downcast_ref()
    }

    /// Like [`host`](Self::host), for updating the panel.
    pub fn host_mut<T: PanelHost<M>>(&mut self, id: &PanelId) -> Option<&mut T> {
        let host: &mut dyn Any = self
            .hosts
            .iter_mut()
            .find(|host| host.id() == *id)?
            .as_mut();
        host.downcast_mut()
    }

    /// Draws the first popup a shown panel is asking for centred over `base`, which it dims and
    /// makes inert; `base` itself when no panel asks anything. The question of a hidden panel
    /// is not drawn: nothing on screen says what it is about.
    pub fn overlay_popup<'a>(&'a self, base: Element<'a, M>) -> Element<'a, M> {
        match self.popups().next() {
            Some(popup) => crate::dialogs::modal(base, popup),
            None => base,
        }
    }

    /// Whether a shown panel is asking a question in a popup, which makes the window modal.
    pub fn has_popup(&self) -> bool {
        self.popups().next().is_some()
    }

    /// The popups of the panels that are docked or open as the overlay.
    fn popups(&self) -> impl Iterator<Item = Element<'_, M>> {
        self.hosts
            .iter()
            .filter(|host| self.dock.is_visible(&host.id()))
            .filter_map(|host| host.popup())
    }

    /// Chooses whether the pointer or a click opens the auto-hiding panels of `slot` and saves
    /// the choice. Clicks, F6 and the shortcuts open them either way.
    pub fn set_open_on(&mut self, slot: Slot, open_on: OpenOn) {
        self.dock.set_open_on(slot, open_on);
        self.persist();
    }

    /// What opens the auto-hiding panels of `slot`.
    pub fn open_on(&self, slot: Slot) -> OpenOn {
        self.dock.layout().open_on(slot)
    }

    /// Chooses how the session list's folders start and saves the choice.
    pub fn set_folder_mode(&mut self, mode: FolderMode) {
        self.dock.set_folder_mode(mode);
        self.persist();
    }

    /// How the session list's folders start.
    pub fn folder_mode(&self) -> FolderMode {
        self.dock.layout().folder_mode
    }

    /// The dock state, for reading which panels are docked, collapsed, focused or overlaid.
    pub fn dock(&self) -> &Dock {
        &self.dock
    }

    /// Whether a panel or a quick action field has the keyboard, so the workspace does not.
    pub fn holds_keyboard(&self) -> bool {
        self.dock.focus().is_some() || self.quick_focused
    }

    /// Applies a framework message, saves the layout if it changed and delivers hook events.
    pub fn update(&mut self, message: Message) -> Task<M> {
        match message {
            Message::TabClicked(id) => self.dock.tab_clicked(&id),
            Message::TabActivated(id) => self.dock.activate_drawer(&id),
            Message::TogglePinned(id) => {
                let pinned = self.dock.is_pinned(&id);
                // Using a panel's header counts as focusing it, so unpinning the panel in use
                // keeps it open until focus moves away.
                self.dock.set_focus(Some(&id));
                self.dock.set_pinned(&id, !pinned);
            }
            Message::ToggleCollapsed(id) => self.dock.toggle_collapsed(&id),
            Message::CloseDrawer => self.dock.close_drawer(),
            Message::ToggleExpanded(id) => {
                self.claim_focus(&id);
                self.dock.toggle_expanded(&id);
            }
            Message::ToggleSlot(slot) => self.dock.toggle_slot(slot),
            Message::DismissOverlay => self.dock.dismiss_overlay(),
            Message::TabHovered(id) => self.dock.hover_open(&id),
            Message::OverlayLeft => {
                if !self.overlay_keeps_open() {
                    self.dock.hover_close();
                }
            }
            Message::PanelPressed(id) => self.claim_focus(&id),
            Message::EmptyPressed(id) => return self.blur(BlurCause::EmptyClick, Some(&id)),
            Message::QuickFocused(focused) => self.quick_focused = focused,
            Message::FocusNext => self.dock.cycle_focus(false),
            Message::FocusPrevious => self.dock.cycle_focus(true),
            Message::ResizeStarted(slot) => self.dock.begin_resize(slot),
            Message::PointerMoved(position) => {
                if let Some(slot) = self.dock.resizing() {
                    self.dock.resize_to(slot.resize_axis(position));
                }
            }
            Message::ResizeEnded => {
                self.dock.end_resize();
            }
            Message::ToggleView(item) => {
                let view = self.dock.layout().view.toggled(item);
                self.dock.set_view(view);
            }
            Message::ToggleCloseOnAction(id) => {
                let on = !self.dock.close_on_action(&id);
                self.dock.set_close_on_action(&id, on);
            }
            Message::ResizeDivider(heading) => {
                // The slot of the panel with keyboard focus, when that panel is docked or the
                // open drawer: the keyboard has no pointer to say which divider it means.
                let slot = self
                    .dock
                    .focus()
                    .filter(|id| self.dock.is_docked(id) || self.dock.drawer() == Some(id))
                    .and_then(|id| self.dock.slot_of(id));
                if let Some(slot) = slot
                    && let Some(sign) = slot.resize_sign(heading)
                {
                    self.dock.resize_by(slot, sign * RESIZE_STEP);
                }
            }
        }
        self.persist();
        self.sync()
    }

    /// Tells the panels that an action in drawer panel `id` was attempted, whatever its outcome:
    /// the drawer closes when `id` is the open drawer and its Close on action switch is on.
    pub fn action_done(&mut self, id: &PanelId) -> Task<M> {
        if self.dock.close_on_action(id) && self.dock.drawer() == Some(id) {
            self.dock.close_drawer();
            self.persist();
        }
        self.sync()
    }

    /// Whether leaving the overlay must not close it: a resize drag is running or the overlay
    /// panel asks to stay open.
    fn overlay_keeps_open(&self) -> bool {
        self.dock.resizing().is_some() || self.overlay_panel_keeps_open()
    }

    /// Whether the overlay panel asks to stay open.
    fn overlay_panel_keeps_open(&self) -> bool {
        self.dock
            .overlay()
            .and_then(|id| self.hosts.iter().find(|host| host.id() == *id))
            .is_some_and(|host| host.keeps_open())
    }

    /// Tells every panel that owns its pin button the dock's pinned state.
    fn sync_pins(&mut self) {
        for host in self.hosts.iter_mut().filter(|host| host.owns_pin()) {
            host.pinned_changed(self.dock.is_pinned(&host.id()));
        }
    }

    /// Sends the pinned state, then the visibility and focus hooks for whatever changed since
    /// the last call.
    pub fn sync(&mut self) -> Task<M> {
        self.sync_pins();
        if self.quick_focused && !self.quick_actions_shown() {
            self.quick_focused = false;
        }
        let visible = self.dock.visible_panels();
        let focus = self.dock.focus().cloned();
        let claimed = self.claimed_focus.take();
        let mut events: Vec<(PanelId, Event)> = Vec::new();

        events.extend(
            self.notified_visible
                .difference(&visible)
                .map(|id| (id.clone(), Event::Visible(false))),
        );
        if self.notified_focus != focus {
            events.extend(
                self.notified_focus
                    .clone()
                    .map(|id| (id, Event::Focused(false))),
            );
        }
        events.extend(
            visible
                .difference(&self.notified_visible)
                .map(|id| (id.clone(), Event::Visible(true))),
        );
        if self.notified_focus != focus {
            events.extend(
                focus
                    .clone()
                    .filter(|id| claimed.as_ref() != Some(id))
                    .map(|id| (id, Event::Focused(true))),
            );
        }
        self.notified_visible = visible;
        self.notified_focus = focus;

        let mut hooks = Vec::new();
        let mut gained = Vec::new();
        let mut lost = false;
        for (id, event) in events {
            let Some(host) = self.hosts.iter_mut().find(|host| host.id() == id) else {
                continue;
            };
            match event {
                Event::Visible(visible) => hooks.push(host.visibility_changed(visible)),
                Event::Focused(false) => {
                    lost = true;
                    hooks.push(host.focus_changed(false));
                }
                Event::Focused(true) => gained.push(host.focus_changed(true)),
            }
        }
        // The old panel's widgets are unfocused before the new panel's focus lands: run side by
        // side the two could finish the other way round and leave nothing focused.
        let unfocus = if lost && claimed.is_none() {
            unfocus_all()
        } else {
            Task::none()
        };
        hooks.push(unfocus.chain(Task::batch(gained)));
        Task::batch(hooks)
    }

    /// Whether the bottom strip is drawn with quick actions after its tabs.
    fn quick_actions_shown(&self) -> bool {
        self.view_prefs().shows(ViewItem::Drawer)
            && self
                .dock
                .active_drawer()
                .and_then(|id| self.hosts.iter().find(|host| host.id() == *id))
                .is_some_and(|host| host.quick_actions().is_some())
    }

    /// Opens the bottom panel `id` as the drawer overlay without moving keyboard focus, for
    /// example when a session's SFTP panel opens; it stays until it is dismissed or focus moves
    /// to another panel. Does nothing for a panel of another slot.
    pub fn open_drawer(&mut self, id: &PanelId) -> Task<M> {
        self.dock.open_drawer(id);
        self.persist();
        self.sync()
    }

    /// Closes the open drawer, if any; focus on it returns to the workspace.
    #[cfg(feature = "screenshots")]
    pub fn close_drawer(&mut self) -> Task<M> {
        self.dock.close_drawer();
        self.persist();
        self.sync()
    }

    /// The bottom panel shown as the open drawer.
    #[cfg(all(test, feature = "screenshots"))]
    pub fn open_drawer_panel(&self) -> Option<&PanelId> {
        self.dock.drawer()
    }

    /// Gives the keys to the visible panel `id` because something in it is being used (a name
    /// field was opened): the panel's control already holds the cursor, so unlike F6 the panel
    /// is not asked to place one. Does nothing for a panel that is not shown.
    pub fn take_focus(&mut self, id: &PanelId) -> Task<M> {
        if self.dock.visible_panels().contains(id) {
            self.claim_focus(id);
        }
        self.persist();
        self.sync()
    }

    /// Focuses `id` for the pointer or an edit and has the next `sync` leave the cursor alone.
    /// A docked `id` does not close an overlay whose panel [keeps it open](PanelHost::keeps_open).
    fn claim_focus(&mut self, id: &PanelId) {
        // A press can only land on a visible panel; one queued behind a collapse in the same
        // event batch would otherwise reopen the overlay that just closed.
        if !self.dock.visible_panels().contains(id) {
            return;
        }
        if self.dock.focus() != Some(id) {
            self.claimed_focus = Some(id.clone());
        }
        if self.overlay_panel_keeps_open() {
            self.dock.set_focus_keeping_overlay(Some(id));
        } else {
            self.dock.set_focus(Some(id));
        }
    }

    /// Moves keyboard focus from a panel or a quick action field back to the workspace, as when
    /// the user clicks into it. A side panel that slid in without taking focus (opened by
    /// pointing at it) slides away again; does nothing when no panel, field or such overlay is open.
    pub fn focus_workspace(&mut self) -> Task<M> {
        let quick = std::mem::take(&mut self.quick_focused);
        let unfocused = self.dock.focus().is_none();
        if unfocused && (self.dock.overlay().is_none() || self.dock.drawer().is_some()) {
            return if quick { unfocus_all() } else { Task::none() };
        }
        if unfocused {
            self.dock.dismiss_overlay();
        } else {
            self.dock.set_focus(None);
            self.persist();
        }
        let synced = self.sync();
        if quick {
            unfocus_all().chain(synced)
        } else {
            synced
        }
    }

    /// [`focus_workspace`](Self::focus_workspace) that leaves an open overlay in place: the
    /// keyboard leaves the panel or the quick action field, the overlay stays until the pointer
    /// leaves it or something else closes it.
    pub fn focus_workspace_keeping_overlay(&mut self) -> Task<M> {
        let quick = std::mem::take(&mut self.quick_focused);
        if self.dock.focus().is_none() {
            return if quick { unfocus_all() } else { Task::none() };
        }
        self.dock.release_focus();
        self.persist();
        let synced = self.sync();
        if quick {
            unfocus_all().chain(synced)
        } else {
            synced
        }
    }

    /// Closes a side panel that slid in as the overlay (an unpinned panel, the session list
    /// included) once something was opened from it. A pinned or docked panel and the bottom
    /// drawer stay as they are, and so does the focus unless the overlay held it.
    pub fn collapse_unpinned_overlay(&mut self) -> Task<M> {
        if self.dock.overlay().is_none() || self.dock.drawer().is_some() {
            return Task::none();
        }
        self.dock.dismiss_overlay();
        self.sync()
    }

    /// Dismisses visual focus after a press on blank space inside panel `inside`
    /// ([`BlurCause::EmptyClick`]) or the main window losing focus to another application
    /// ([`BlurCause::WindowUnfocus`]). Every panel hears [`PanelHost::blur`] first. Then, unless
    /// a drag or a menu holds the overlay open ([`PanelHost::keeps_open`]), an overlay the
    /// pointer opened closes, and an empty click outside the overlay closes one opened by a
    /// click or from code too, the drawer included; the open tab is drawn plain whatever stays
    /// open, the active one stays lit. A window losing focus also takes the keyboard from a panel or a
    /// quick action field, keeping their text; after an empty click the press itself focuses
    /// the panel it landed in.
    pub fn blur(&mut self, cause: BlurCause, inside: Option<&PanelId>) -> Task<M> {
        let hooks: Vec<Task<M>> = self.hosts.iter_mut().map(|host| host.blur(cause)).collect();
        let away = cause == BlurCause::WindowUnfocus;
        let quick = away && std::mem::take(&mut self.quick_focused);
        if !self.overlay_keeps_open() {
            let pressed_in_overlay = inside.is_some() && self.dock.overlay() == inside;
            let close = match cause {
                BlurCause::EmptyClick if pressed_in_overlay => CloseOverlay::Never,
                BlurCause::EmptyClick => CloseOverlay::Any,
                BlurCause::WindowUnfocus => CloseOverlay::Hovered,
            };
            self.dock.blur(close, !away);
        }
        self.persist();
        let synced = self.sync();
        let synced = if quick {
            unfocus_all().chain(synced)
        } else {
            synced
        };
        Task::batch(hooks.into_iter().chain([synced]))
    }

    /// Keyboard shortcuts always, and pointer tracking while a resize is in progress. Each
    /// message names the window it came from (see [`FromWindow`]); the panels live in the
    /// main window, so the host drops messages from other windows.
    pub fn subscription(&self) -> Subscription<FromWindow<Message>> {
        let keys = event::listen_with(key_event);
        if self.dock.resizing().is_some() {
            Subscription::batch([keys, event::listen_with(drag_event)])
        } else {
            keys
        }
    }

    /// Writes the layout when it changed. Not during a resize drag, which would write on every
    /// pointer move; the drag's end saves the result. A failed save is reported and retried on
    /// the next change.
    fn persist(&mut self) {
        if self.dock.resizing().is_some() || self.dock.layout() == &self.saved {
            return;
        }
        let Some(store) = &self.store else { return };
        match store.save(self.dock.layout()) {
            Ok(()) => {
                self.saved = self.dock.layout().clone();
                self.notice = None;
            }
            Err(err) => {
                tracing::error!(error = %err, "panel layout could not be saved");
                self.notice = Some(strings::panel_layout_save_failed(&err.to_string()));
            }
        }
    }
}

impl<M: Send + 'static> Panels<M> {
    /// Which parts of the window are shown. One setting for every window.
    pub fn view_prefs(&self) -> ViewPrefs {
        self.dock.layout().view
    }

    /// The width of the toolbar's connect bar: the saved one, or the default.
    pub fn connect_width(&self) -> f32 {
        self.dock.layout().connect_width()
    }

    /// Keeps `width` (clamped) as the connect bar's width and saves it.
    pub fn set_connect_width(&mut self, width: f32) {
        let mut layout = self.dock.layout().clone();
        layout.connect_width = Some(PanelLayout::clamp_connect_width(width));
        self.dock.apply_layout(layout);
        self.persist();
    }

    /// The profile list's share of the profiles window's width: the saved one, or the default.
    pub fn profile_list_split(&self) -> f32 {
        self.dock.layout().profile_list_split()
    }

    /// Keeps `share` (clamped) as the profile list's share of the profiles window and saves it.
    pub fn set_profile_list_split(&mut self, share: f32) {
        let mut layout = self.dock.layout().clone();
        layout.profile_list_split = Some(PanelLayout::clamp_profile_list_split(share));
        self.dock.apply_layout(layout);
        self.persist();
    }

    /// The session history's share of the session list's height.
    pub fn history_split(&self) -> f32 {
        self.dock.layout().history_split
    }

    /// Keeps `share` (clamped) as the session history's share and saves it.
    pub fn set_history_split(&mut self, share: f32) {
        let mut layout = self.dock.layout().clone();
        layout.history_split = PanelLayout::clamp_history_split(share);
        self.dock.apply_layout(layout);
        self.persist();
    }

    /// The file browsers' area sizes: the saved ones, or the defaults.
    pub fn files_split(&self) -> FileSplitPrefs {
        self.dock.layout().files_split()
    }

    /// Keeps `prefs` (clamped) as the file browsers' area sizes and saves them.
    pub fn set_files_split(&mut self, prefs: FileSplitPrefs) {
        let mut layout = self.dock.layout().clone();
        layout.files_split = Some(prefs.sanitized());
        self.dock.apply_layout(layout);
        self.persist();
    }
}

enum Event {
    Visible(bool),
    Focused(bool),
}

/// The panel framework's keyboard chords, without the Escape that closes an overlay (that one
/// depends on whether a widget used the key). One definition: [`shortcut`] acts on it and the
/// terminal's reserved keys (`reserved_keys`) ask it, so a chord added here is never also sent
/// to a remote host.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Chord {
    /// Move a slot's divider.
    Resize(Heading),
    /// Show or hide a slot.
    ToggleSlot(Slot),
    FocusNext,
    FocusPrevious,
}

impl Chord {
    /// The chord a key stands for; key repeat and focus status play no part.
    pub fn of(key: &Key, modifiers: keyboard::Modifiers) -> Option<Self> {
        let Key::Named(named) = key else { return None };
        let slot_chord = modifiers.control() && modifiers.alt() && !modifiers.shift();
        let resize_chord =
            modifiers.control() && modifiers.alt() && modifiers.shift() && !modifiers.logo();
        let plain = !modifiers.control() && !modifiers.alt() && !modifiers.logo();
        match named {
            Named::ArrowLeft if resize_chord => Some(Self::Resize(Heading::Left)),
            Named::ArrowRight if resize_chord => Some(Self::Resize(Heading::Right)),
            Named::ArrowUp if resize_chord => Some(Self::Resize(Heading::Up)),
            Named::ArrowDown if resize_chord => Some(Self::Resize(Heading::Down)),
            Named::ArrowLeft if slot_chord => Some(Self::ToggleSlot(Slot::Left)),
            Named::ArrowDown if slot_chord => Some(Self::ToggleSlot(Slot::Bottom)),
            Named::F6 if plain && modifiers.shift() => Some(Self::FocusPrevious),
            Named::F6 if plain => Some(Self::FocusNext),
            _ => None,
        }
    }

    /// Every chord, in the order the keyboard shortcuts window lists them.
    pub const ALL: [Self; 8] = [
        Self::ToggleSlot(Slot::Left),
        Self::ToggleSlot(Slot::Bottom),
        Self::FocusNext,
        Self::FocusPrevious,
        Self::Resize(Heading::Left),
        Self::Resize(Heading::Right),
        Self::Resize(Heading::Up),
        Self::Resize(Heading::Down),
    ];

    /// The keys of the chord ([`Self::of`]), as shown to the user.
    pub const fn label(self) -> &'static str {
        match self {
            Self::ToggleSlot(Slot::Left) => "Ctrl+Alt+Left",
            Self::ToggleSlot(Slot::Bottom) => "Ctrl+Alt+Down",
            Self::FocusNext => "F6",
            Self::FocusPrevious => "Shift+F6",
            Self::Resize(Heading::Left) => "Ctrl+Alt+Shift+Left",
            Self::Resize(Heading::Right) => "Ctrl+Alt+Shift+Right",
            Self::Resize(Heading::Up) => "Ctrl+Alt+Shift+Up",
            Self::Resize(Heading::Down) => "Ctrl+Alt+Shift+Down",
        }
    }

    /// What the chord does.
    pub const fn describe(self) -> &'static str {
        match self {
            Self::ToggleSlot(Slot::Left) => strings::KEYMAP_TOGGLE_SESSION_LIST,
            Self::ToggleSlot(Slot::Bottom) => strings::KEYMAP_TOGGLE_DRAWER,
            Self::FocusNext => strings::KEYMAP_FOCUS_NEXT_REGION,
            Self::FocusPrevious => strings::KEYMAP_FOCUS_PREVIOUS_REGION,
            Self::Resize(Heading::Left) => strings::KEYMAP_RESIZE_LEFT,
            Self::Resize(Heading::Right) => strings::KEYMAP_RESIZE_RIGHT,
            Self::Resize(Heading::Up) => strings::KEYMAP_RESIZE_UP,
            Self::Resize(Heading::Down) => strings::KEYMAP_RESIZE_DOWN,
        }
    }

    fn message(self) -> Message {
        match self {
            Self::Resize(heading) => Message::ResizeDivider(heading),
            Self::ToggleSlot(slot) => Message::ToggleSlot(slot),
            Self::FocusNext => Message::FocusNext,
            Self::FocusPrevious => Message::FocusPrevious,
        }
    }
}

/// The framework message a key press stands for, if any. Escape only counts when no widget
/// used it (for example to leave a text input).
pub fn shortcut(event: &keyboard::Event, status: event::Status) -> Option<Message> {
    let keyboard::Event::KeyPressed {
        key,
        modifiers,
        repeat,
        ..
    } = event
    else {
        return None;
    };
    if let Some(chord) = Chord::of(key, *modifiers) {
        // Holding the resize chord keeps resizing; every other shortcut fires once per press.
        return (!*repeat || matches!(chord, Chord::Resize(_))).then(|| chord.message());
    }
    let plain = !modifiers.control() && !modifiers.alt() && !modifiers.logo();
    match key {
        Key::Named(Named::Escape)
            if !*repeat && plain && !modifiers.shift() && status == event::Status::Ignored =>
        {
            Some(Message::DismissOverlay)
        }
        _ => None,
    }
}

fn key_event(
    event: iced::Event,
    status: event::Status,
    window: window::Id,
) -> Option<FromWindow<Message>> {
    match event {
        iced::Event::Keyboard(event) => shortcut(&event, status).map(|m| (Some(window), m)),
        _ => None,
    }
}

fn drag_event(
    event: iced::Event,
    _status: event::Status,
    window: window::Id,
) -> Option<FromWindow<Message>> {
    match event {
        iced::Event::Mouse(mouse::Event::CursorMoved { position }) => {
            Some((Some(window), Message::PointerMoved(position)))
        }
        // Wherever the release lands, it ends the resize.
        iced::Event::Mouse(mouse::Event::ButtonReleased(mouse::Button::Left)) => {
            Some((None, Message::ResizeEnded))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use iced::keyboard::{Location, Modifiers, key};
    use iced::widget::{column, space};

    use super::dock::TabKind;
    use super::*;
    use crate::layout;

    /// A panel that records the hooks it receives.
    struct Stub {
        id: &'static str,
        slots: Vec<Slot>,
        log: Vec<String>,
    }

    impl Stub {
        fn new(id: &'static str, slots: &[Slot]) -> Self {
            Self {
                id,
                slots: slots.to_vec(),
                log: Vec::new(),
            }
        }
    }

    impl PanelHost<()> for Stub {
        fn id(&self) -> PanelId {
            PanelId::new(self.id)
        }
        fn title(&self) -> &str {
            self.id
        }
        fn icon(&self) -> &str {
            "S"
        }
        fn slots(&self) -> &[Slot] {
            &self.slots
        }
        fn view(&self) -> Element<'_, ()> {
            space::horizontal().into()
        }
        fn visibility_changed(&mut self, visible: bool) -> Task<()> {
            self.log.push(format!("visible={visible}"));
            Task::none()
        }
        fn focus_changed(&mut self, focused: bool) -> Task<()> {
            self.log.push(format!("focus={focused}"));
            Task::none()
        }
        fn blur(&mut self, cause: BlurCause) -> Task<()> {
            self.log.push(format!("blur={cause:?}"));
            Task::none()
        }
    }

    fn id(name: &str) -> PanelId {
        PanelId::new(name)
    }

    fn panels_with(entries: &[(&'static str, Slot)]) -> Panels<()> {
        let mut panels = Panels::default();
        for (name, slot) in entries {
            panels
                .register(Stub::new(name, &Slot::ALL), *slot)
                .expect("register");
        }
        panels
    }

    fn log(panels: &Panels<()>, name: &str) -> Vec<String> {
        panels.host::<Stub>(&id(name)).expect("stub").log.clone()
    }

    /// A panel that draws its own pin and remembers the pinned state it was told.
    struct PinOwner {
        id: &'static str,
        owns: bool,
        told: Option<bool>,
    }

    impl PanelHost<()> for PinOwner {
        fn id(&self) -> PanelId {
            PanelId::new(self.id)
        }
        fn title(&self) -> &str {
            self.id
        }
        fn icon(&self) -> &str {
            "P"
        }
        fn slots(&self) -> &[Slot] {
            &[Slot::Left]
        }
        fn view(&self) -> Element<'_, ()> {
            space::horizontal().into()
        }
        fn owns_pin(&self) -> bool {
            self.owns
        }
        fn pinned_changed(&mut self, pinned: bool) {
            self.told = Some(pinned);
        }
    }

    #[test]
    fn a_panel_that_owns_its_pin_is_told_the_dock_state_after_every_change() {
        let mut panels = Panels::<()>::default();
        for (name, owns) in [("owner", true), ("plain", false)] {
            let host = PinOwner {
                id: name,
                owns,
                told: None,
            };
            panels.register(host, Slot::Left).expect("register");
        }
        let told =
            |panels: &Panels<()>, name: &str| panels.host::<PinOwner>(&id(name)).unwrap().told;

        let _ = panels.sync();
        assert_eq!(told(&panels, "owner"), Some(true));
        assert_eq!(
            told(&panels, "plain"),
            None,
            "a panel without the pin is not told"
        );

        let _ = panels.update(Message::TogglePinned(id("owner")));
        assert_eq!(told(&panels, "owner"), Some(false));
        let _ = panels.update(Message::TogglePinned(id("owner")));
        assert_eq!(told(&panels, "owner"), Some(true));
    }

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

    fn slot_shortcut(key: Named) -> keyboard::Event {
        press(Key::Named(key), Modifiers::CTRL | Modifiers::ALT)
    }

    #[test]
    fn a_registered_stub_lands_in_its_slot_and_can_be_collapsed_and_expanded() {
        let mut panels = panels_with(&[("tree", Slot::Left)]);

        let plan = panels.dock().plan(Slot::Left);
        assert_eq!(plan.docked, vec![id("tree")]);
        assert!(panels.dock().plan(Slot::Bottom).is_empty());

        let _ = panels.update(Message::ToggleCollapsed(id("tree")));
        assert!(panels.dock().plan(Slot::Left).docked.is_empty());
        assert_eq!(panels.dock().plan(Slot::Left).tabs.len(), 1);

        let _ = panels.update(Message::TabClicked(id("tree")));
        assert_eq!(panels.dock().plan(Slot::Left).docked, vec![id("tree")]);
    }

    #[test]
    fn a_panel_cannot_register_in_a_slot_it_does_not_offer() {
        let mut panels = Panels::<()>::default();
        let result = panels.register(Stub::new("tree", &[Slot::Left]), Slot::Bottom);

        assert_eq!(
            result,
            Err(RegisterError::SlotNotAllowed {
                id: id("tree"),
                slot: Slot::Bottom
            })
        );
        assert!(panels.host::<Stub>(&id("tree")).is_none());
    }

    #[test]
    fn a_duplicate_id_is_refused_and_keeps_the_first_panel() {
        let mut panels = panels_with(&[("tree", Slot::Left)]);

        let result = panels.register(Stub::new("tree", &Slot::ALL), Slot::Bottom);

        assert_eq!(result, Err(RegisterError::Duplicate(id("tree"))));
        assert_eq!(panels.dock().slot_of(&id("tree")), Some(Slot::Left));
    }

    #[test]
    fn the_concrete_panel_is_reachable_by_id_and_type() {
        let mut panels = panels_with(&[("tree", Slot::Left)]);
        panels
            .host_mut::<Stub>(&id("tree"))
            .expect("stub")
            .log
            .push("updated".to_owned());

        assert_eq!(log(&panels, "tree"), vec!["updated"]);
        assert!(panels.host::<Stub>(&id("missing")).is_none());
    }

    #[test]
    fn unpinning_the_focused_panel_and_moving_focus_away_auto_hides_it_in_place() {
        let mut panels = panels_with(&[("tree", Slot::Left)]);
        let _ = panels.update(Message::FocusNext);
        let docked_extent = panels.dock().plan(Slot::Left).extent();

        let _ = panels.update(Message::TogglePinned(id("tree")));
        let open = panels.dock().plan(Slot::Left);
        assert_eq!(open.overlay, Some(id("tree")));

        let _ = panels.update(Message::FocusNext);
        let hidden = panels.dock().plan(Slot::Left);
        assert_eq!(hidden.overlay, None);
        assert_eq!(hidden.tabs[0].kind, TabKind::AutoHide);
        assert_eq!(
            hidden.extent(),
            open.extent(),
            "the workspace does not resize when the overlay opens or closes"
        );
        assert!(hidden.extent() < docked_extent);
    }

    /// A panel with one text field that takes focus when the panel does. Like the real panels
    /// it returns no task when it loses focus.
    struct Field {
        name: &'static str,
        slots: Vec<Slot>,
    }

    impl Field {
        fn new(name: &'static str) -> Self {
            Self {
                name,
                slots: Slot::ALL.to_vec(),
            }
        }
    }

    impl PanelHost<()> for Field {
        fn id(&self) -> PanelId {
            PanelId::new(self.name)
        }
        fn title(&self) -> &str {
            self.name
        }
        fn icon(&self) -> &str {
            "F"
        }
        fn slots(&self) -> &[Slot] {
            &self.slots
        }
        fn view(&self) -> Element<'_, ()> {
            iced::widget::text_input("", "").id(self.name).into()
        }
        fn focus_changed(&mut self, focused: bool) -> Task<()> {
            if focused {
                iced::widget::operation::focus(self.name)
            } else {
                Task::none()
            }
        }
    }

    /// A bottom panel with a text field in the strip.
    struct QuickField(&'static str);

    impl PanelHost<()> for QuickField {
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
            &[Slot::Bottom]
        }
        fn view(&self) -> Element<'_, ()> {
            space::horizontal().into()
        }
        fn quick_actions(&self) -> Option<Element<'_, ()>> {
            Some(iced::widget::text_input("", "").id(self.0).into())
        }
    }

    /// `quick` (a strip field) and `plain` (none) as bottom tabs, `quick` active.
    fn quick_field_panels() -> Panels<()> {
        let mut panels = Panels::<()>::default();
        panels
            .register(QuickField("quick"), Slot::Bottom)
            .expect("bottom");
        panels
            .register(Stub::new("plain", &[Slot::Bottom]), Slot::Bottom)
            .expect("bottom");
        panels
    }

    #[test]
    fn a_focused_strip_field_holds_the_keyboard_until_the_workspace_is_clicked() {
        let mut panels = quick_field_panels();
        assert!(!panels.holds_keyboard());

        let _ = panels.update(Message::QuickFocused(true));
        assert!(panels.holds_keyboard());
        assert_eq!(panels.dock().focus(), None, "the strip is no dock panel");
        assert_eq!(panels.dock().drawer(), None);

        let unfocus = panels.focus_workspace();
        assert!(!panels.holds_keyboard());
        assert!(unfocus.units() > 0, "the field drops its widget focus");
        assert_eq!(panels.focus_workspace().units(), 0, "nothing left to drop");
    }

    #[test]
    fn a_strip_field_that_is_no_longer_shown_cannot_hold_the_keyboard() {
        let mut panels = quick_field_panels();
        let _ = panels.update(Message::QuickFocused(true));
        let _ = panels.update(Message::TabActivated(id("plain")));
        assert!(
            !panels.holds_keyboard(),
            "the active tab has no strip field"
        );

        let _ = panels.update(Message::TabActivated(id("quick")));
        let _ = panels.update(Message::QuickFocused(true));
        assert!(panels.holds_keyboard());
        let _ = panels.update(Message::ToggleView(ViewItem::Drawer));
        assert!(!panels.holds_keyboard(), "the strip is hidden");
    }

    #[test]
    fn a_panel_that_loses_focus_to_the_workspace_loses_its_focused_text_field() {
        use super::focus_probe::{focus_round_trip, named};

        let (held, after) = focus_round_trip(Field::new("a"), Slot::Left);

        assert_eq!(held, Some(named("a")));
        assert_eq!(after, None, "typing no longer reaches the panel's field");
    }

    #[test]
    fn focus_moving_between_panels_unfocuses_the_old_field_before_focusing_the_new_one() {
        use super::focus_probe::{Probe, named};

        let mut panels = Panels::<()>::default();
        for name in ["a", "b"] {
            panels
                .register(Field::new(name), Slot::Left)
                .expect("register");
        }
        let first = panels.update(Message::FocusNext);
        let second = panels.update(Message::FocusNext);
        let unchanged = panels.sync();
        let fields = |name| panels.host::<Field>(&id(name)).expect("field").view();
        let mut probe = Probe::new(iced::widget::column![fields("a"), fields("b")].into());

        assert_eq!(probe.apply(first), 1);
        assert_eq!(probe.focused(), Some(named("a")));

        assert_eq!(probe.apply(second), 2, "one unfocus, then one focus");
        assert_eq!(
            probe.focused(),
            Some(named("b")),
            "the unfocus of a must not run after the focus of b"
        );

        assert_eq!(
            probe.apply(unchanged),
            0,
            "no change of focus, no widget work"
        );
        assert_eq!(probe.focused(), Some(named("b")));
    }

    #[test]
    fn hooks_report_visibility_and_focus_changes_once() {
        let mut panels = panels_with(&[("tree", Slot::Left)]);
        let _ = panels.sync();
        assert_eq!(log(&panels, "tree"), vec!["visible=true"]);

        let _ = panels.sync();
        assert_eq!(log(&panels, "tree").len(), 1, "nothing changed");

        let _ = panels.update(Message::FocusNext);
        let _ = panels.update(Message::ToggleCollapsed(id("tree")));

        assert_eq!(
            log(&panels, "tree"),
            vec!["visible=true", "focus=true", "visible=false", "focus=false"]
        );
    }

    #[test]
    fn drawer_hooks_fire_once_per_open_and_close() {
        let mut panels = panels_with(&[("a", Slot::Bottom), ("b", Slot::Bottom)]);
        let _ = panels.sync();
        assert!(
            log(&panels, "a").is_empty(),
            "a closed drawer tab is not visible"
        );

        let _ = panels.update(Message::TabClicked(id("a")));
        let _ = panels.sync();
        assert_eq!(log(&panels, "a"), vec!["visible=true", "focus=true"]);

        let _ = panels.update(Message::TabClicked(id("b")));
        assert_eq!(
            log(&panels, "a"),
            vec!["visible=true", "focus=true", "visible=false", "focus=false"]
        );
        assert_eq!(log(&panels, "b"), vec!["visible=true", "focus=true"]);

        // Focus leaving closes the drawer too: it is an overlay.
        let _ = panels.focus_workspace();
        assert_eq!(
            log(&panels, "b"),
            vec!["visible=true", "focus=true", "visible=false", "focus=false"]
        );

        let _ = panels.update(Message::TabClicked(id("b")));
        let _ = panels.update(Message::CloseDrawer);
        let _ = panels.sync();
        assert_eq!(log(&panels, "b").len(), 8, "opened and closed again");
        assert_eq!(log(&panels, "a").len(), 4, "a heard nothing more");
    }

    #[test]
    fn an_attempted_action_closes_the_drawer_only_when_the_panel_asked_for_it() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut panels = panels_with(&[("cmd", Slot::Bottom), ("bars", Slot::Bottom)]);
        panels.load_persisted(dir.path());
        let open = |panels: &mut Panels<()>, name: &str| {
            let _ = panels.update(Message::TabClicked(id(name)));
        };

        open(&mut panels, "cmd");
        let _ = panels.action_done(&id("cmd"));
        assert_eq!(panels.dock().drawer(), Some(&id("cmd")), "off by default");

        let _ = panels.update(Message::ToggleCloseOnAction(id("cmd")));
        assert!(panels.dock().close_on_action(&id("cmd")));
        assert!(!panels.dock().close_on_action(&id("bars")), "per drawer");
        let _ = panels.action_done(&id("bars"));
        assert_eq!(
            panels.dock().drawer(),
            Some(&id("cmd")),
            "an action in another panel leaves the open drawer"
        );
        let _ = panels.action_done(&id("cmd"));
        assert_eq!(panels.dock().drawer(), None);
        let _ = panels.action_done(&id("cmd"));
        assert_eq!(panels.dock().drawer(), None, "a closed drawer stays closed");

        let mut restarted = panels_with(&[("cmd", Slot::Bottom), ("bars", Slot::Bottom)]);
        restarted.load_persisted(dir.path());
        assert!(restarted.dock().close_on_action(&id("cmd")), "saved");

        let _ = panels.update(Message::ToggleCloseOnAction(id("cmd")));
        open(&mut panels, "cmd");
        let _ = panels.action_done(&id("cmd"));
        assert_eq!(
            panels.dock().drawer(),
            Some(&id("cmd")),
            "switched off again"
        );
    }

    #[test]
    fn the_expand_button_expands_the_open_drawer_and_gives_it_the_keys() {
        let mut panels = panels_with(&[("cmd", Slot::Bottom), ("bars", Slot::Bottom)]);
        let _ = panels.open_drawer(&id("cmd"));
        assert_eq!(panels.dock().focus(), None, "opened without focus");

        let _ = panels.update(Message::ToggleExpanded(id("cmd")));
        assert!(panels.dock().is_expanded(&id("cmd")));
        assert_eq!(panels.dock().focus(), Some(&id("cmd")));
        assert_eq!(panels.dock().drawer(), Some(&id("cmd")));

        let _ = panels.update(Message::ToggleExpanded(id("cmd")));
        assert!(!panels.dock().is_expanded(&id("cmd")));

        let _ = panels.update(Message::ToggleExpanded(id("cmd")));
        let _ = panels.update(Message::CloseDrawer);
        assert!(
            !panels.dock().is_expanded(&id("cmd")),
            "closing collapses it"
        );
    }

    #[test]
    fn a_docked_panel_has_no_close_on_action() {
        let mut panels = panels_with(&[("tree", Slot::Left), ("cmd", Slot::Bottom)]);
        let _ = panels.update(Message::ToggleCloseOnAction(id("tree")));
        assert!(!panels.dock().close_on_action(&id("tree")));
    }

    #[test]
    fn hovering_a_drawer_tab_opens_nothing_until_the_drawer_is_set_to_hover() {
        let mut panels = panels_with(&[("tree", Slot::Left), ("cmd", Slot::Bottom)]);

        let _ = panels.update(Message::TabHovered(id("cmd")));
        assert_eq!(panels.dock().drawer(), None, "a click opens it by default");

        panels.set_open_on(Slot::Bottom, OpenOn::Hover);
        let _ = panels.update(Message::TabHovered(id("cmd")));
        assert_eq!(panels.dock().drawer(), Some(&id("cmd")));
    }

    #[test]
    fn the_open_triggers_and_folder_memory_are_saved_and_restored() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut panels = panels_with(&[("tree", Slot::Left), ("cmd", Slot::Bottom)]);
        panels.load_persisted(dir.path());
        assert_eq!(panels.open_on(Slot::Left), OpenOn::Hover);
        assert_eq!(panels.open_on(Slot::Bottom), OpenOn::Click);
        assert_eq!(panels.folder_mode(), FolderMode::Remember);

        panels.set_open_on(Slot::Left, OpenOn::Click);
        panels.set_open_on(Slot::Bottom, OpenOn::Hover);
        panels.set_folder_mode(FolderMode::Collapsed);

        let mut restored = panels_with(&[("tree", Slot::Left), ("cmd", Slot::Bottom)]);
        restored.load_persisted(dir.path());
        assert_eq!(restored.open_on(Slot::Left), OpenOn::Click);
        assert_eq!(restored.open_on(Slot::Bottom), OpenOn::Hover);
        assert_eq!(restored.folder_mode(), FolderMode::Collapsed);
    }

    #[test]
    fn hovering_a_drawer_tab_opens_it_without_focus_and_leaving_it_closes_it() {
        let mut panels = panels_with(&[("tree", Slot::Left), ("cmd", Slot::Bottom)]);
        panels.set_open_on(Slot::Bottom, OpenOn::Hover);

        let _ = panels.update(Message::TabHovered(id("cmd")));

        assert_eq!(panels.dock().drawer(), Some(&id("cmd")));
        assert_eq!(panels.dock().focus(), None, "hover never takes the keys");
        assert_eq!(log(&panels, "cmd"), vec!["visible=true"]);

        let _ = panels.update(Message::OverlayLeft);

        assert_eq!(panels.dock().drawer(), None);
        assert_eq!(log(&panels, "cmd"), vec!["visible=true", "visible=false"]);
    }

    #[test]
    fn a_press_inside_the_drawer_keeps_it_when_the_pointer_leaves_and_escape_closes_it() {
        let mut panels = panels_with(&[("tree", Slot::Left), ("cmd", Slot::Bottom)]);
        panels.set_open_on(Slot::Bottom, OpenOn::Hover);
        let _ = panels.update(Message::TabHovered(id("cmd")));

        let _ = panels.update(Message::PanelPressed(id("cmd")));
        let _ = panels.update(Message::OverlayLeft);
        assert_eq!(panels.dock().drawer(), Some(&id("cmd")));
        assert_eq!(panels.dock().focus(), Some(&id("cmd")));

        let escape = press(Key::Named(Named::Escape), Modifiers::empty());
        let dismiss = shortcut(&escape, event::Status::Ignored).expect("escape");
        let _ = panels.update(dismiss);

        assert_eq!(panels.dock().drawer(), None, "Escape closes the drawer");
        assert_eq!(panels.dock().focus(), None);
        assert_eq!(
            log(&panels, "cmd"),
            vec!["visible=true", "visible=false", "focus=false"]
        );
    }

    #[test]
    fn a_press_takes_focus_without_the_focus_hook_so_the_pressed_field_keeps_the_cursor() {
        use super::focus_probe::{Probe, named};

        let mut panels = Panels::<()>::default();
        for name in ["a", "b"] {
            panels
                .register(Field::new(name), Slot::Left)
                .expect("register");
        }
        let first = panels.update(Message::FocusNext);
        let pressed = panels.update(Message::PanelPressed(id("b")));
        let again = panels.update(Message::PanelPressed(id("b")));
        let fields = |name| panels.host::<Field>(&id(name)).expect("field").view();
        let mut probe = Probe::new(iced::widget::column![fields("a"), fields("b")].into());

        assert_eq!(probe.apply(first), 1);
        assert_eq!(probe.focused(), Some(named("a")));

        assert_eq!(panels.dock().focus(), Some(&id("b")));
        assert_eq!(
            probe.apply(pressed),
            0,
            "no hook, no unfocus of the pressed field"
        );
        assert_eq!(
            probe.focused(),
            Some(named("a")),
            "the press moved no cursor"
        );
        assert_eq!(probe.apply(again), 0);
    }

    #[test]
    fn taking_focus_by_message_moves_the_keys_to_a_visible_panel_without_the_focus_hook() {
        let mut panels = panels_with(&[("tree", Slot::Left), ("cmd", Slot::Bottom)]);
        let _ = panels.open_drawer(&id("cmd"));
        assert_eq!(panels.dock().focus(), None);

        let _ = panels.take_focus(&id("cmd"));

        assert_eq!(panels.dock().focus(), Some(&id("cmd")));
        assert_eq!(panels.dock().drawer(), Some(&id("cmd")), "it stays open");
        assert_eq!(log(&panels, "cmd"), vec!["visible=true"]);

        let _ = panels.focus_workspace();
        let _ = panels.take_focus(&id("cmd"));
        assert_eq!(
            panels.dock().focus(),
            None,
            "a closed drawer is not a panel in use"
        );
        assert_eq!(panels.dock().drawer(), None);
    }

    #[test]
    fn a_click_on_the_backdrop_closes_a_drawer_opened_by_code() {
        let mut panels = panels_with(&[("tree", Slot::Left), ("cmd", Slot::Bottom)]);
        let _ = panels.open_drawer(&id("cmd"));
        let _ = panels.update(Message::OverlayLeft);
        assert_eq!(panels.dock().drawer(), Some(&id("cmd")), "leaving keeps it");

        let _ = panels.update(Message::DismissOverlay);

        assert_eq!(panels.dock().drawer(), None);
    }

    #[test]
    fn open_drawer_shows_a_bottom_panel_without_taking_focus_and_does_not_save_it() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut panels = panels_with(&[("tree", Slot::Left), ("cmd", Slot::Bottom)]);
        panels.load_persisted(dir.path());

        let _ = panels.open_drawer(&id("cmd"));

        assert_eq!(panels.dock().drawer(), Some(&id("cmd")));
        assert_eq!(panels.dock().focus(), None);
        assert_eq!(log(&panels, "cmd"), vec!["visible=true"]);
        assert_eq!(
            panels.dock().plan(Slot::Bottom).extent(),
            dock::STRIP_THICKNESS,
            "the workspace keeps its height"
        );
        // Any saved change writes the file while the drawer is open.
        let _ = panels.update(Message::ResizeStarted(Slot::Bottom));
        let _ = panels.update(Message::PointerMoved(Point::new(0.0, 500.0)));
        let _ = panels.update(Message::PointerMoved(Point::new(0.0, 470.0)));
        let _ = panels.update(Message::ResizeEnded);
        let text = std::fs::read_to_string(dir.path().join("panel-layout.toml")).expect("saved");
        assert!(!text.contains("drawer = \""), "{text}");
        let mut restarted = panels_with(&[("tree", Slot::Left), ("cmd", Slot::Bottom)]);
        restarted.load_persisted(dir.path());
        assert_eq!(restarted.dock().drawer(), None, "not restored");
        assert_eq!(
            restarted.dock().plan(Slot::Bottom).size,
            size_of(&panels, Slot::Bottom),
            "the height is"
        );
    }

    #[test]
    fn the_selected_drawer_tab_survives_a_restart_with_the_drawer_closed() {
        let dir = tempfile::tempdir().expect("tempdir");
        let entries = [
            ("tree", Slot::Left),
            ("cmd", Slot::Bottom),
            ("scripts", Slot::Bottom),
        ];
        let mut panels = panels_with(&entries);
        panels.load_persisted(dir.path());
        assert_eq!(panels.dock().active_drawer(), Some(&id("cmd")));

        let _ = panels.update(Message::TabActivated(id("scripts")));

        let mut restarted = panels_with(&entries);
        restarted.load_persisted(dir.path());
        assert_eq!(restarted.dock().active_drawer(), Some(&id("scripts")));
        assert_eq!(restarted.dock().drawer(), None, "the drawer stays closed");
    }

    #[test]
    fn a_saved_drawer_tab_that_is_not_a_bottom_panel_falls_back_to_the_first() {
        for saved in ["tree", "gone"] {
            let dir = tempfile::tempdir().expect("tempdir");
            std::fs::write(
                dir.path().join("panel-layout.toml"),
                format!("schema_version = 2\ndrawer_tab = \"{saved}\"\n"),
            )
            .expect("write");
            let mut panels = panels_with(&[
                ("tree", Slot::Left),
                ("cmd", Slot::Bottom),
                ("scripts", Slot::Bottom),
            ]);

            panels.load_persisted(dir.path());

            assert_eq!(panels.dock().active_drawer(), Some(&id("cmd")), "{saved}");
        }
    }

    #[test]
    fn the_keyboard_resizes_the_open_drawer() {
        let mut panels = panels_with(&[("cmd", Slot::Bottom)]);
        let start = size_of(&panels, Slot::Bottom);
        let _ = panels.update(Message::ResizeDivider(Heading::Up));
        assert_eq!(size_of(&panels, Slot::Bottom), start, "no drawer open");

        let _ = panels.update(Message::TabClicked(id("cmd")));
        let _ = panels.update(Message::ResizeDivider(Heading::Up));
        assert_eq!(size_of(&panels, Slot::Bottom), start + RESIZE_STEP);
    }

    /// What F6 does to the real panels: each one it lands on gets a task that really focuses a
    /// control in that panel's own view, and focus can come back with Shift+F6.
    #[test]
    fn f6_focus_lands_on_a_control_of_each_panel_and_shift_f6_returns() {
        use super::button_bar_panel::ButtonBarPanel;
        use super::command_panel::CommandPanel;
        use super::focus_probe::{Probe, named};
        use crate::automation::panel::ScriptsPanel;

        // The control each panel focuses, by panel id. The button bar has no bars here, so its
        // picker is empty (not focusable) and Import takes the focus.
        let expected = |panel: &PanelId| match panel.as_str() {
            "command-panel" => named("command-panel-input"),
            "button-bars" => named("button-bars-import"),
            "scripts" => named("scripts-filter"),
            other => panic!("unexpected panel {other}"),
        };
        let mut panels = Panels::<crate::app::Message>::default();
        panels
            .register(CommandPanel::new(), Slot::Bottom)
            .expect("command panel");
        panels
            .register(ButtonBarPanel::default(), Slot::Bottom)
            .expect("button bars");
        panels
            .register(ScriptsPanel::default(), Slot::Bottom)
            .expect("scripts");

        // Runs the task a focus move returned against the view of the panel that now has focus.
        let focused_control = |panels: &Panels<crate::app::Message>, task| {
            let focus = panels.dock().focus().expect("a panel has focus").clone();
            let view = match focus.as_str() {
                "command-panel" => panels.host::<CommandPanel>(&focus).expect("host").view(),
                "button-bars" => {
                    let host = panels.host::<ButtonBarPanel>(&focus).expect("host");
                    column![host.header_actions().expect("header"), host.view()].into()
                }
                _ => panels.host::<ScriptsPanel>(&focus).expect("host").view(),
            };
            let mut probe = Probe::new(view);
            probe.apply(task);
            (focus, probe.focused())
        };

        // Each tab opens its panel as the drawer with the focus on its first control.
        let order = [
            CommandPanel::panel_id(),
            ButtonBarPanel::panel_id(),
            ScriptsPanel::panel_id(),
        ];
        for panel in &order {
            let task = panels.update(Message::TabClicked(panel.clone()));
            let (focus, control) = focused_control(&panels, task);
            assert_eq!(&focus, panel);
            assert_eq!(control, Some(expected(&focus)), "tab onto {focus}");
        }

        // F6 leaves the last one for the workspace, which closes the drawer, and Shift+F6 walks
        // back through the panels, opening each as the drawer.
        let _ = panels.update(Message::FocusNext);
        assert_eq!(panels.dock().focus(), None);
        assert_eq!(panels.dock().drawer(), None);
        for panel in order.iter().rev() {
            let task = panels.update(Message::FocusPrevious);
            let (focus, control) = focused_control(&panels, task);
            assert_eq!(&focus, panel);
            assert_eq!(panels.dock().drawer(), Some(panel));
            assert_eq!(control, Some(expected(&focus)), "Shift+F6 onto {focus}");
        }
    }

    #[test]
    fn the_slot_shortcut_toggles_the_slot() {
        let mut panels = panels_with(&[("tree", Slot::Left), ("cmd", Slot::Bottom)]);

        let toggle = shortcut(&slot_shortcut(Named::ArrowLeft), event::Status::Ignored)
            .expect("ctrl+alt+left is a shortcut");
        let _ = panels.update(toggle);
        assert!(!panels.dock().is_slot_visible(Slot::Left));
        assert!(panels.dock().plan(Slot::Left).docked.is_empty());
        assert!(panels.dock().is_slot_visible(Slot::Bottom));

        let toggle =
            shortcut(&slot_shortcut(Named::ArrowLeft), event::Status::Ignored).expect("shortcut");
        let _ = panels.update(toggle);
        assert!(panels.dock().is_slot_visible(Slot::Left));

        let bottom = shortcut(&slot_shortcut(Named::ArrowDown), event::Status::Ignored)
            .expect("ctrl+alt+down is a shortcut");
        let _ = panels.update(bottom.clone());
        assert_eq!(panels.dock().drawer(), Some(&id("cmd")), "opens the drawer");
        assert_eq!(panels.dock().focus(), Some(&id("cmd")));
        let _ = panels.update(bottom);
        assert_eq!(panels.dock().drawer(), None, "and closes it again");

        assert!(
            shortcut(&slot_shortcut(Named::ArrowRight), event::Status::Ignored).is_none(),
            "ctrl+alt+right is not a panel shortcut"
        );
    }

    #[test]
    fn f6_cycles_focus_and_escape_closes_the_overlay() {
        let mut panels = panels_with(&[("tree", Slot::Left)]);
        let _ = panels.update(Message::TabClicked(id("tree")));
        let _ = panels.update(Message::TogglePinned(id("tree")));
        assert!(panels.dock().overlay().is_some());

        let escape = press(Key::Named(Named::Escape), Modifiers::empty());
        assert!(
            shortcut(&escape, event::Status::Captured).is_none(),
            "a widget that used Escape keeps it"
        );
        let dismiss = shortcut(&escape, event::Status::Ignored).expect("escape");
        let _ = panels.update(dismiss);
        assert!(panels.dock().overlay().is_none());

        let next = shortcut(
            &press(Key::Named(Named::F6), Modifiers::empty()),
            event::Status::Captured,
        )
        .expect("f6");
        let _ = panels.update(next);
        assert_eq!(panels.dock().focus(), Some(&id("tree")));
        assert!(
            panels.dock().overlay().is_some(),
            "focusing an auto-hidden panel opens it"
        );

        let previous = shortcut(
            &press(Key::Named(Named::F6), Modifiers::SHIFT),
            event::Status::Ignored,
        )
        .expect("shift+f6");
        let _ = panels.update(previous);
        assert_eq!(panels.dock().focus(), None);
    }

    /// A panel that can say it needs to stay open.
    struct Busy {
        busy: bool,
    }

    impl PanelHost<()> for Busy {
        fn id(&self) -> PanelId {
            id("tree")
        }
        fn title(&self) -> &str {
            "tree"
        }
        fn icon(&self) -> &str {
            "T"
        }
        fn slots(&self) -> &[Slot] {
            &Slot::ALL
        }
        fn view(&self) -> Element<'_, ()> {
            space::horizontal().into()
        }
        fn keeps_open(&self) -> bool {
            self.busy
        }
    }

    /// An unpinned `tree` panel, so its edge tab opens it as an overlay.
    fn auto_hide_panels() -> Panels<()> {
        let mut panels = Panels::default();
        panels
            .register(Busy { busy: false }, Slot::Left)
            .expect("register");
        panels.dock.set_pinned(&id("tree"), false);
        panels
    }

    #[test]
    fn hovering_the_tab_opens_the_overlay_and_leaving_it_closes_it_without_moving_focus() {
        let mut panels = auto_hide_panels();

        let _ = panels.update(Message::TabHovered(id("tree")));
        assert_eq!(panels.dock().overlay(), Some(&id("tree")));
        assert_eq!(panels.dock().focus(), None, "hover never takes the keys");

        let _ = panels.update(Message::OverlayLeft);
        assert_eq!(panels.dock().overlay(), None);
        assert_eq!(panels.dock().focus(), None);
    }

    #[test]
    fn moving_the_keys_to_the_workspace_closes_a_hover_opened_overlay_and_a_click_opened_one() {
        let mut panels = auto_hide_panels();
        let _ = panels.update(Message::TabHovered(id("tree")));
        assert_eq!(panels.dock().focus(), None);

        let _ = panels.focus_workspace();
        assert_eq!(panels.dock().overlay(), None, "hover");

        let _ = panels.update(Message::TabClicked(id("tree")));
        assert_eq!(panels.dock().overlay(), Some(&id("tree")));

        let _ = panels.focus_workspace();
        assert_eq!(panels.dock().overlay(), None, "click");
    }

    #[test]
    fn collapsing_the_unpinned_overlay_closes_a_hover_and_a_click_opened_one() {
        let mut panels = auto_hide_panels();
        let _ = panels.update(Message::TabHovered(id("tree")));
        let _ = panels.collapse_unpinned_overlay();
        assert_eq!(panels.dock().overlay(), None, "hover");

        let _ = panels.update(Message::TabClicked(id("tree")));
        assert_eq!(panels.dock().focus(), Some(&id("tree")));
        let _ = panels.collapse_unpinned_overlay();
        assert_eq!(panels.dock().overlay(), None, "click");
        assert_eq!(panels.dock().focus(), None, "the overlay held the focus");
    }

    #[test]
    fn a_press_queued_behind_a_collapse_does_not_reopen_the_overlay() {
        let mut panels = auto_hide_panels();
        let _ = panels.update(Message::TabClicked(id("tree")));
        let _ = panels.collapse_unpinned_overlay();

        let _ = panels.update(Message::PanelPressed(id("tree")));

        assert_eq!(panels.dock().overlay(), None);
        assert_eq!(panels.dock().focus(), None);
    }

    #[test]
    fn a_press_on_the_visible_unpinned_overlay_claims_focus() {
        let mut panels = auto_hide_panels();
        let _ = panels.update(Message::TabHovered(id("tree")));
        assert_eq!(panels.dock().focus(), None);

        let _ = panels.update(Message::PanelPressed(id("tree")));

        assert_eq!(panels.dock().overlay(), Some(&id("tree")));
        assert_eq!(panels.dock().focus(), Some(&id("tree")));
    }

    #[test]
    fn collapsing_the_unpinned_overlay_leaves_a_pinned_panel_and_an_open_drawer() {
        let mut panels = panels_with(&[("tree", Slot::Left), ("cmd", Slot::Bottom)]);
        let _ = panels.update(Message::TabClicked(id("tree")));
        let focus = panels.dock().focus().cloned();
        let _ = panels.collapse_unpinned_overlay();
        assert_eq!(panels.dock().focus(), focus.as_ref(), "pinned: untouched");

        let _ = panels.open_drawer(&id("cmd"));
        let _ = panels.collapse_unpinned_overlay();
        assert_eq!(panels.dock().drawer(), Some(&id("cmd")));
    }

    #[test]
    fn moving_the_keys_to_the_workspace_leaves_a_pinned_panel_and_an_open_drawer() {
        let mut panels = panels_with(&[("tree", Slot::Left), ("cmd", Slot::Bottom)]);
        let _ = panels.open_drawer(&id("cmd"));

        let _ = panels.focus_workspace();

        assert_eq!(panels.dock().drawer(), Some(&id("cmd")));
        assert_eq!(panels.dock().overlay(), Some(&id("cmd")));
    }

    #[test]
    fn a_blur_reaches_every_panel_with_its_cause() {
        let mut panels = panels_with(&[("tree", Slot::Left), ("cmd", Slot::Bottom)]);

        let _ = panels.update(Message::EmptyPressed(id("tree")));
        let _ = panels.blur(BlurCause::WindowUnfocus, None);

        for name in ["tree", "cmd"] {
            let blurs: Vec<String> = log(&panels, name)
                .into_iter()
                .filter(|entry| entry.starts_with("blur="))
                .collect();
            assert_eq!(blurs, ["blur=EmptyClick", "blur=WindowUnfocus"], "{name}");
        }
    }

    /// `tree` docked and the bottom panel `cmd` open as the drawer by a click on its tab.
    fn clicked_drawer_panels() -> Panels<()> {
        let mut panels = panels_with(&[("tree", Slot::Left), ("cmd", Slot::Bottom)]);
        let _ = panels.update(Message::TabClicked(id("cmd")));
        assert_eq!(panels.dock().drawer(), Some(&id("cmd")));
        assert_eq!(panels.dock().focus(), Some(&id("cmd")));
        panels
    }

    /// Whether the bottom strip draws `name`'s tab as the open or active one.
    fn drawn_lit(panels: &Panels<()>, name: &str) -> bool {
        let drawn = drawn_tab(panels, name);
        drawn.open || drawn.active
    }

    fn drawn_tab(panels: &Panels<()>, name: &str) -> super::dock::Tab {
        let plan = panels.dock().plan(Slot::Bottom);
        let tab = plan
            .tabs
            .iter()
            .find(|tab| tab.id == id(name))
            .expect("a tab");
        plan.drawn(tab)
    }

    #[test]
    fn an_empty_click_outside_a_click_opened_drawer_closes_it_and_leaves_its_tab_plain() {
        let mut panels = clicked_drawer_panels();
        assert!(drawn_lit(&panels, "cmd"));

        let _ = panels.update(Message::EmptyPressed(id("tree")));

        assert_eq!(panels.dock().drawer(), None);
        assert!(!drawn_tab(&panels, "cmd").open, "the open look is gone");
        assert!(drawn_tab(&panels, "cmd").active, "the active tab stays lit");

        let _ = panels.update(Message::TabClicked(id("cmd")));
        assert!(
            drawn_tab(&panels, "cmd").open,
            "using the tab opens it again"
        );
    }

    #[test]
    fn an_empty_click_inside_the_drawer_keeps_it_open() {
        let mut panels = clicked_drawer_panels();

        let _ = panels.update(Message::EmptyPressed(id("cmd")));
        let _ = panels.update(Message::PanelPressed(id("cmd")));

        assert_eq!(panels.dock().drawer(), Some(&id("cmd")));
        assert_eq!(panels.dock().focus(), Some(&id("cmd")));
        assert!(drawn_lit(&panels, "cmd"), "pressing in the drawer uses it");
    }

    #[test]
    fn losing_window_focus_keeps_a_click_opened_drawer_but_drops_its_focus_and_highlight() {
        let mut panels = clicked_drawer_panels();

        let _ = panels.blur(BlurCause::WindowUnfocus, None);

        assert_eq!(panels.dock().drawer(), Some(&id("cmd")), "still open");
        assert_eq!(
            panels.dock().focus(),
            None,
            "the drawer header is not focused"
        );
        assert!(!drawn_tab(&panels, "cmd").open, "its tab is not drawn open");
        assert!(drawn_tab(&panels, "cmd").active, "its tab stays active");
        assert!(!panels.holds_keyboard());
    }

    #[test]
    fn a_blur_closes_a_hover_opened_overlay_whatever_its_cause_unless_the_panel_keeps_it() {
        for cause in [BlurCause::EmptyClick, BlurCause::WindowUnfocus] {
            let mut panels = auto_hide_panels();
            let _ = panels.update(Message::TabHovered(id("tree")));
            let _ = panels.blur(cause, None);
            assert_eq!(panels.dock().overlay(), None, "{cause:?}");

            let mut panels = auto_hide_panels();
            let _ = panels.update(Message::TabHovered(id("tree")));
            panels.host_mut::<Busy>(&id("tree")).expect("busy").busy = true;
            let _ = panels.blur(cause, None);
            assert_eq!(panels.dock().overlay(), Some(&id("tree")), "{cause:?} busy");
        }
    }

    #[test]
    fn losing_window_focus_unfocuses_the_field_of_a_focused_panel_and_keeps_its_text() {
        use focus_probe::{Probe, named};

        let mut panels = Panels::<()>::default();
        panels
            .register(Field::new("cmd"), Slot::Bottom)
            .expect("register");
        let _ = panels.open_drawer(&id("cmd"));
        let gained = panels.update(Message::FocusNext);
        let lost = panels.blur(BlurCause::WindowUnfocus, None);

        let mut probe = Probe::new(panels.host::<Field>(&id("cmd")).expect("field").view());
        probe.apply(gained);
        assert_eq!(probe.focused(), Some(named("cmd")));
        probe.apply(lost);
        assert_eq!(probe.focused(), None);
        assert_eq!(panels.dock().drawer(), Some(&id("cmd")), "the drawer stays");
    }

    #[test]
    fn an_empty_click_leaves_the_keyboard_to_the_press() {
        let mut panels = clicked_drawer_panels();
        let _ = panels.update(Message::QuickFocused(true));

        let _ = panels.update(Message::EmptyPressed(id("cmd")));

        assert_eq!(panels.dock().focus(), Some(&id("cmd")));
        assert!(panels.holds_keyboard());
    }

    #[test]
    fn hovering_the_tab_of_a_pinned_or_collapsed_panel_opens_nothing() {
        let mut panels = panels_with(&[("tree", Slot::Left)]);
        let _ = panels.update(Message::TabHovered(id("tree")));
        assert_eq!(panels.dock().overlay(), None);

        let _ = panels.update(Message::ToggleCollapsed(id("tree")));
        let _ = panels.update(Message::TabHovered(id("tree")));
        assert_eq!(panels.dock().overlay(), None);
    }

    #[test]
    fn leaving_an_overlay_opened_by_click_or_f6_keeps_it() {
        let mut panels = auto_hide_panels();
        let _ = panels.update(Message::TabClicked(id("tree")));
        let _ = panels.update(Message::OverlayLeft);
        assert_eq!(panels.dock().overlay(), Some(&id("tree")), "click");

        let _ = panels.update(Message::FocusNext);
        let _ = panels.update(Message::FocusNext);
        let _ = panels.update(Message::OverlayLeft);
        assert_eq!(panels.dock().overlay(), Some(&id("tree")), "F6");
    }

    #[test]
    fn pressing_inside_a_hover_opened_overlay_focuses_it_and_makes_it_stay() {
        let mut panels = auto_hide_panels();
        let _ = panels.update(Message::TabHovered(id("tree")));

        let _ = panels.update(Message::PanelPressed(id("tree")));
        let _ = panels.update(Message::OverlayLeft);

        assert_eq!(panels.dock().overlay(), Some(&id("tree")));
        assert_eq!(panels.dock().focus(), Some(&id("tree")));
    }

    #[test]
    fn leaving_is_ignored_while_the_panel_keeps_itself_open_or_a_divider_drags() {
        let mut panels = auto_hide_panels();
        let _ = panels.update(Message::TabHovered(id("tree")));
        panels.host_mut::<Busy>(&id("tree")).expect("busy").busy = true;
        let _ = panels.update(Message::OverlayLeft);
        assert_eq!(panels.dock().overlay(), Some(&id("tree")), "busy");

        panels.host_mut::<Busy>(&id("tree")).expect("busy").busy = false;
        let _ = panels.update(Message::ResizeStarted(Slot::Left));
        let _ = panels.update(Message::OverlayLeft);
        assert_eq!(panels.dock().overlay(), Some(&id("tree")), "dragging");

        let _ = panels.update(Message::ResizeEnded);
        let _ = panels.update(Message::OverlayLeft);
        assert_eq!(panels.dock().overlay(), None);
    }

    /// A docked `docs` panel and a busy-able bottom panel `tree`, which is open as the drawer.
    fn drawer_over_docs(busy: bool) -> Panels<()> {
        let mut panels = Panels::default();
        panels
            .register(Stub::new("docs", &Slot::ALL), Slot::Left)
            .expect("register");
        panels
            .register(Busy { busy }, Slot::Bottom)
            .expect("register");
        let _ = panels.open_drawer(&id("tree"));
        panels
    }

    #[test]
    fn a_press_in_a_docked_panel_leaves_a_drawer_that_keeps_itself_open() {
        let mut panels = drawer_over_docs(true);

        let _ = panels.update(Message::PanelPressed(id("docs")));

        assert_eq!(panels.dock().drawer(), Some(&id("tree")));
        assert_eq!(
            panels.dock().focus(),
            Some(&id("docs")),
            "the press focuses"
        );
    }

    #[test]
    fn a_press_in_a_docked_panel_still_closes_a_drawer_that_does_not_keep_itself_open() {
        let mut panels = drawer_over_docs(false);

        let _ = panels.update(Message::PanelPressed(id("docs")));

        assert_eq!(panels.dock().drawer(), None);
        assert_eq!(panels.dock().focus(), Some(&id("docs")));
    }

    #[test]
    fn a_kept_drawer_opened_by_the_pointer_closes_once_it_is_idle_and_the_pointer_leaves() {
        let mut panels = Panels::<()>::default();
        panels
            .register(Stub::new("docs", &Slot::ALL), Slot::Left)
            .expect("register");
        panels
            .register(Busy { busy: true }, Slot::Bottom)
            .expect("register");
        panels.dock.set_open_on(Slot::Bottom, OpenOn::Hover);
        let _ = panels.update(Message::TabHovered(id("tree")));
        let _ = panels.update(Message::PanelPressed(id("docs")));
        let _ = panels.update(Message::OverlayLeft);
        assert_eq!(panels.dock().drawer(), Some(&id("tree")), "busy");

        panels.host_mut::<Busy>(&id("tree")).expect("busy").busy = false;
        let _ = panels.update(Message::OverlayLeft);

        assert_eq!(panels.dock().drawer(), None);
    }

    #[test]
    fn unrelated_keys_and_repeats_are_not_shortcuts() {
        let ignored = event::Status::Ignored;
        assert!(
            shortcut(
                &press(Key::Named(Named::ArrowLeft), Modifiers::empty()),
                ignored
            )
            .is_none()
        );
        assert!(
            shortcut(
                &press(Key::Named(Named::ArrowLeft), Modifiers::CTRL),
                ignored
            )
            .is_none()
        );
        assert!(
            shortcut(
                &press(Key::Character("a".into()), Modifiers::CTRL | Modifiers::ALT),
                ignored
            )
            .is_none()
        );
        let mut repeated = slot_shortcut(Named::ArrowLeft);
        if let keyboard::Event::KeyPressed { repeat, .. } = &mut repeated {
            *repeat = true;
        }
        assert!(shortcut(&repeated, ignored).is_none());
    }

    fn resize_shortcut(key: Named) -> keyboard::Event {
        press(
            Key::Named(key),
            Modifiers::CTRL | Modifiers::ALT | Modifiers::SHIFT,
        )
    }

    fn size_of(panels: &Panels<()>, slot: Slot) -> f32 {
        panels.dock().plan(slot).size
    }

    #[test]
    fn the_resize_shortcut_names_the_way_the_divider_moves() {
        let ignored = event::Status::Ignored;
        for (key, heading) in [
            (Named::ArrowLeft, Heading::Left),
            (Named::ArrowRight, Heading::Right),
            (Named::ArrowUp, Heading::Up),
            (Named::ArrowDown, Heading::Down),
        ] {
            let message = shortcut(&resize_shortcut(key), ignored).expect("resize chord");
            assert!(
                matches!(message, Message::ResizeDivider(h) if h == heading),
                "{key:?} -> {message:?}"
            );
        }

        // Ctrl+Alt+arrow still shows or hides the slot; the resize chord is not that.
        assert!(matches!(
            shortcut(&slot_shortcut(Named::ArrowLeft), ignored),
            Some(Message::ToggleSlot(Slot::Left))
        ));
        assert!(shortcut(&slot_shortcut(Named::ArrowUp), ignored).is_none());
        for modifiers in [
            Modifiers::CTRL | Modifiers::SHIFT,
            Modifiers::ALT | Modifiers::SHIFT,
            Modifiers::SHIFT,
            Modifiers::CTRL | Modifiers::ALT | Modifiers::SHIFT | Modifiers::LOGO,
        ] {
            assert!(
                shortcut(&press(Key::Named(Named::ArrowLeft), modifiers), ignored).is_none(),
                "{modifiers:?}"
            );
        }

        // Holding the chord keeps resizing; holding the slot chord does not toggle repeatedly.
        let held = |mut event: keyboard::Event| {
            if let keyboard::Event::KeyPressed { repeat, .. } = &mut event {
                *repeat = true;
            }
            event
        };
        assert!(shortcut(&held(resize_shortcut(Named::ArrowRight)), ignored).is_some());
        assert!(shortcut(&held(slot_shortcut(Named::ArrowLeft)), ignored).is_none());
    }

    #[test]
    fn the_resize_shortcut_moves_the_focused_panels_divider_like_a_drag() {
        for (slot, grow, shrink, across) in [
            (Slot::Left, Heading::Right, Heading::Left, Heading::Up),
            (Slot::Bottom, Heading::Up, Heading::Down, Heading::Left),
        ] {
            // The bottom panel is opened as the drawer first, so F6 reaches it.
            let focused = || {
                let mut panels = panels_with(&[("tree", slot)]);
                let _ = panels.open_drawer(&id("tree"));
                let _ = panels.update(Message::FocusNext);
                panels
            };
            let mut panels = focused();
            let start = size_of(&panels, slot);

            let _ = panels.update(Message::ResizeDivider(grow));
            assert_eq!(
                size_of(&panels, slot),
                start + RESIZE_STEP,
                "{slot:?} grows"
            );
            let _ = panels.update(Message::ResizeDivider(shrink));
            let _ = panels.update(Message::ResizeDivider(shrink));
            assert_eq!(
                size_of(&panels, slot),
                start - RESIZE_STEP,
                "{slot:?} shrinks"
            );
            let _ = panels.update(Message::ResizeDivider(across));
            assert_eq!(
                size_of(&panels, slot),
                start - RESIZE_STEP,
                "{slot:?}: a divider does not move {across:?}"
            );

            // The same result as dragging the handle by one step the same way.
            let mut dragged = panels_with(&[("tree", slot)]);
            let _ = dragged.update(Message::ResizeStarted(slot));
            let (from, to) = match slot {
                Slot::Left => (100.0, 100.0 + RESIZE_STEP),
                Slot::Bottom => (100.0, 100.0 - RESIZE_STEP),
            };
            let _ = dragged.update(Message::PointerMoved(Point::new(from, from)));
            let _ = dragged.update(Message::PointerMoved(Point::new(to, to)));
            let _ = dragged.update(Message::ResizeEnded);
            let mut stepped = focused();
            let _ = stepped.update(Message::ResizeDivider(grow));
            assert_eq!(size_of(&stepped, slot), size_of(&dragged, slot), "{slot:?}");
        }
    }

    #[test]
    fn the_connect_width_is_clamped_saved_and_loaded_again() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut panels = panels_with(&[("tree", Slot::Left)]);
        panels.load_persisted(dir.path());
        assert_eq!(panels.connect_width(), state::CONNECT_WIDTH_DEFAULT);
        let saved = || {
            LayoutStore::open(dir.path())
                .expect("open")
                .load()
                .layout
                .connect_width
        };
        assert_eq!(saved(), None);

        panels.set_connect_width(640.0);
        assert_eq!(panels.connect_width(), 640.0);
        assert_eq!(saved(), Some(640.0));

        panels.set_connect_width(1.0);
        assert_eq!(saved(), Some(state::CONNECT_WIDTH_MIN));

        let mut again = panels_with(&[("tree", Slot::Left)]);
        again.load_persisted(dir.path());
        assert_eq!(again.connect_width(), state::CONNECT_WIDTH_MIN);
    }

    #[test]
    fn the_profile_list_split_is_clamped_saved_and_loaded_again() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut panels = panels_with(&[("tree", Slot::Left)]);
        panels.load_persisted(dir.path());
        assert_eq!(
            panels.profile_list_split(),
            state::PROFILE_LIST_SPLIT_DEFAULT
        );
        let saved = || {
            LayoutStore::open(dir.path())
                .expect("open")
                .load()
                .layout
                .profile_list_split
        };
        assert_eq!(saved(), None);

        panels.set_profile_list_split(0.3);
        assert_eq!(panels.profile_list_split(), 0.3);
        assert_eq!(saved(), Some(0.3));

        panels.set_profile_list_split(0.99);
        assert_eq!(saved(), Some(state::PROFILE_LIST_SPLIT_MAX));

        let mut again = panels_with(&[("tree", Slot::Left)]);
        again.load_persisted(dir.path());
        assert_eq!(again.profile_list_split(), state::PROFILE_LIST_SPLIT_MAX);
    }

    #[test]
    fn forgetting_a_panel_saves_the_layout_without_it_and_loading_prunes_stale_entries() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = LayoutStore::open(dir.path()).expect("open");
        let mut seeded = PanelLayout::default();
        seeded.panel_mut(&id("old-default"));
        seeded.panel_mut(&id("old-custom")).pinned = false;
        seeded.panel_mut(&id("closing")).pinned = false;
        store.save(&seeded).expect("save");

        let mut panels = panels_with(&[("tree", Slot::Left)]);
        panels.load_persisted(dir.path());
        let loaded = &panels.dock().layout().panels;
        assert!(
            !loaded.contains_key("old-default"),
            "default prefs are pruned"
        );
        assert!(loaded.contains_key("old-custom"));

        panels.forget(&id("closing"));

        let saved = store.load().layout.panels;
        assert!(!saved.contains_key("closing"));
        assert!(saved.contains_key("old-custom"));
    }

    #[test]
    fn toggling_a_view_item_saves_it_and_tells_the_hidden_panel_it_is_gone() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut panels = panels_with(&[("tree", Slot::Left), ("drawer", Slot::Bottom)]);
        panels.load_persisted(dir.path());
        let _ = panels.update(Message::TabClicked(id("drawer")));
        assert_eq!(log(&panels, "drawer"), ["visible=true", "focus=true"]);
        let saved = || {
            LayoutStore::open(dir.path())
                .expect("open")
                .load()
                .layout
                .view
        };
        assert_eq!(saved(), ViewPrefs::default());

        let _ = panels.update(Message::ToggleView(ViewItem::Drawer));

        assert!(!panels.view_prefs().shows(ViewItem::Drawer));
        assert!(panels.view_prefs().shows(ViewItem::SessionList));
        assert_eq!(
            log(&panels, "drawer"),
            ["visible=true", "focus=true", "visible=false", "focus=false"],
            "sync tells the hidden panel"
        );
        assert_eq!(saved(), panels.view_prefs());

        let _ = panels.update(Message::ToggleView(ViewItem::StatusBar));
        let mut again = panels_with(&[("tree", Slot::Left), ("drawer", Slot::Bottom)]);
        again.load_persisted(dir.path());
        assert_eq!(again.view_prefs(), panels.view_prefs());
        assert!(!again.view_prefs().shows(ViewItem::StatusBar));
        assert!(again.dock().plan(Slot::Bottom).is_empty());
    }

    #[test]
    fn keyboard_resizing_stays_in_the_slot_bounds_and_is_saved() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut panels = panels_with(&[("tree", Slot::Left)]);
        panels.load_persisted(dir.path());
        let _ = panels.update(Message::FocusNext);
        let saved = || {
            LayoutStore::open(dir.path())
                .expect("open")
                .load()
                .layout
                .left
                .size
        };

        let _ = panels.update(Message::ResizeDivider(Heading::Right));
        assert_eq!(saved(), Slot::Left.default_size() + RESIZE_STEP);

        for _ in 0..100 {
            let _ = panels.update(Message::ResizeDivider(Heading::Right));
        }
        assert_eq!(size_of(&panels, Slot::Left), Slot::Left.max_size());
        assert_eq!(saved(), Slot::Left.max_size());
        for _ in 0..100 {
            let _ = panels.update(Message::ResizeDivider(Heading::Left));
        }
        assert_eq!(size_of(&panels, Slot::Left), Slot::Left.min_size());
    }

    #[test]
    fn the_resize_shortcut_needs_a_focused_panel_that_is_docked() {
        // Nothing has keyboard focus: the keyboard cannot say which divider it means.
        let mut panels = panels_with(&[("tree", Slot::Left)]);
        let start = size_of(&panels, Slot::Left);
        let _ = panels.update(Message::ResizeDivider(Heading::Right));
        assert_eq!(size_of(&panels, Slot::Left), start);

        // A focused panel that is only an overlay has no divider.
        let _ = panels.update(Message::TogglePinned(id("tree")));
        assert_eq!(panels.dock().plan(Slot::Left).overlay, Some(id("tree")));
        let _ = panels.update(Message::ResizeDivider(Heading::Right));
        assert_eq!(size_of(&panels, Slot::Left), start);

        // Another slot's panel is left alone.
        let mut two = panels_with(&[("tree", Slot::Left), ("log", Slot::Bottom)]);
        let _ = two.update(Message::FocusNext);
        let bottom = size_of(&two, Slot::Bottom);
        let _ = two.update(Message::ResizeDivider(Heading::Up));
        assert_eq!(size_of(&two, Slot::Bottom), bottom);
    }

    #[test]
    fn a_resize_drag_changes_the_size_and_saves_only_when_it_ends() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut panels = panels_with(&[("tree", Slot::Left)]);
        panels.load_persisted(dir.path());
        let start = panels.dock().layout().left.size;

        let _ = panels.update(Message::ResizeStarted(Slot::Left));
        let _ = panels.update(Message::PointerMoved(Point::new(100.0, 5.0)));
        let _ = panels.update(Message::PointerMoved(Point::new(150.0, 5.0)));
        assert_eq!(panels.dock().plan(Slot::Left).size, start + 50.0);
        assert_eq!(
            LayoutStore::open(dir.path())
                .expect("open")
                .load()
                .layout
                .left
                .size,
            start,
            "nothing is written mid-drag"
        );

        let _ = panels.update(Message::ResizeEnded);
        assert_eq!(
            LayoutStore::open(dir.path())
                .expect("open")
                .load()
                .layout
                .left
                .size,
            start + 50.0
        );
        assert!(panels.dock().resizing().is_none());

        // Pointer movement after the drag is ignored.
        let _ = panels.update(Message::PointerMoved(Point::new(900.0, 5.0)));
        assert_eq!(panels.dock().plan(Slot::Left).size, start + 50.0);
    }

    #[test]
    fn the_layout_round_trips_through_storage_into_a_fresh_instance() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut first = panels_with(&[("tree", Slot::Left), ("cmd", Slot::Bottom)]);
        first.load_persisted(dir.path());
        let _ = first.update(Message::TogglePinned(id("tree")));
        let _ = first.update(Message::TabClicked(id("cmd")));
        let _ = first.update(Message::ToggleSlot(Slot::Left));
        let _ = first.update(Message::ResizeStarted(Slot::Bottom));
        let _ = first.update(Message::PointerMoved(Point::new(0.0, 500.0)));
        let _ = first.update(Message::PointerMoved(Point::new(0.0, 450.0)));
        let _ = first.update(Message::ResizeEnded);

        // Registered before and after loading: both orders must see the saved state.
        let mut second = panels_with(&[("tree", Slot::Left), ("cmd", Slot::Bottom)]);
        second.load_persisted(dir.path());
        let mut third = Panels::<()>::default();
        third.load_persisted(dir.path());
        for (name, slot) in [("tree", Slot::Left), ("cmd", Slot::Bottom)] {
            third
                .register(Stub::new(name, &Slot::ALL), slot)
                .expect("register");
        }

        for restored in [&second, &third] {
            assert!(!restored.dock().is_pinned(&id("tree")));
            assert!(!restored.dock().is_slot_visible(Slot::Left));
            assert_eq!(
                restored.dock().plan(Slot::Bottom).size,
                first.dock().plan(Slot::Bottom).size
            );
            assert!(restored.notice().is_none());
        }
        assert_eq!(second.dock().layout(), first.dock().layout());
        assert_eq!(first.dock().drawer(), Some(&id("cmd")));
        assert_eq!(
            second.dock().drawer(),
            None,
            "an open drawer is not restored"
        );
        assert_eq!(third.dock().drawer(), None);
        assert_eq!(third.dock().layout(), first.dock().layout());
    }

    #[test]
    fn a_corrupt_layout_file_falls_back_to_defaults_and_reports_it() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(
            dir.path().join("panel-layout.toml"),
            "{{ definitely not toml",
        )
        .expect("write");
        let mut panels = panels_with(&[("tree", Slot::Left)]);

        panels.load_persisted(dir.path());

        assert_eq!(panels.dock().layout(), &PanelLayout::default());
        assert!(panels.notice().is_some());
        assert!(panels.dock().is_docked(&id("tree")));
    }

    #[test]
    fn a_missing_layout_file_is_a_normal_first_run() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut panels = panels_with(&[("tree", Slot::Left)]);

        panels.load_persisted(dir.path());

        assert!(panels.notice().is_none());
        assert!(
            !dir.path().join("panel-layout.toml").exists(),
            "loading does not write"
        );
    }

    #[test]
    fn an_unwritable_config_location_reports_and_keeps_working() {
        let dir = tempfile::tempdir().expect("tempdir");
        let blocker = dir.path().join("file");
        std::fs::write(&blocker, "x").expect("write");
        let mut panels = panels_with(&[("tree", Slot::Left)]);

        // A file where the config directory should be: the store cannot open.
        panels.load_persisted(&blocker);
        let _ = panels.update(Message::ToggleCollapsed(id("tree")));

        assert!(panels.notice().is_some());
        assert!(panels.dock().is_collapsed(&id("tree")));
    }

    #[test]
    fn every_dock_state_builds_a_view_inside_the_layout() {
        let mut panels = panels_with(&[
            ("tree", Slot::Left),
            ("cmd", Slot::Bottom),
            ("sftp", Slot::Bottom),
        ]);
        let build = |panels: &Panels<()>| {
            let mut slots = layout::Slots::default();
            panels.fill_slots(&mut slots, |_| ());
            drop(layout::view(slots));
        };

        build(&panels);
        let _ = panels.update(Message::ToggleCollapsed(id("tree")));
        build(&panels);
        let _ = panels.update(Message::TogglePinned(id("cmd")));
        let _ = panels.update(Message::TabClicked(id("cmd")));
        build(&panels);
        let _ = panels.update(Message::TabClicked(id("sftp")));
        let _ = panels.update(Message::ToggleSlot(Slot::Bottom));
        build(&panels);
    }

    #[test]
    fn slot_extents_reach_the_layout_only_for_slots_with_panels() {
        let panels = panels_with(&[("tree", Slot::Left)]);
        let mut slots = layout::Slots::<()>::default();

        panels.fill_slots(&mut slots, |_| ());

        assert!(slots.left.is_some());
        assert!(slots.bottom.is_none(), "an empty slot is left out");
        assert_eq!(slots.extents.left, panels.dock().plan(Slot::Left).extent());
        assert_eq!(slots.extents.bottom, layout::Extents::default().bottom);
        assert!(slots.overlay.is_none());
    }

    /// A panel that asks a question while `asking` is set.
    struct Asker {
        asking: bool,
    }

    impl PanelHost<()> for Asker {
        fn id(&self) -> PanelId {
            PanelId::new("asker")
        }
        fn title(&self) -> &str {
            "asker"
        }
        fn icon(&self) -> &str {
            "A"
        }
        fn slots(&self) -> &[Slot] {
            &[Slot::Left]
        }
        fn view(&self) -> Element<'_, ()> {
            space::horizontal().into()
        }
        fn popup(&self) -> Option<Element<'_, ()>> {
            self.asking.then(|| {
                crate::dialogs::popup::Popup::confirm("asker", "Title", "Sure?", "Yes", (), ())
                    .view()
            })
        }
    }

    #[test]
    fn a_panel_question_blocks_the_window_under_it() {
        use crate::dialogs::keys::harness::Ui;
        use crate::widgets::key_button::key_button;

        let base = || -> Element<'static, ()> {
            iced::widget::column![key_button(iced::widget::text("Base")).on_press(())].into()
        };
        let mut panels = Panels::<()>::default();
        panels
            .register(Asker { asking: false }, Slot::Left)
            .expect("register");
        assert!(!panels.has_popup());
        assert_eq!(
            Ui::new(panels.overlay_popup(base())).focusables().len(),
            1,
            "without a question the base is as it was"
        );

        panels
            .host_mut::<Asker>(&id("asker"))
            .expect("asker")
            .asking = true;

        assert!(panels.has_popup());
        assert_eq!(
            Ui::new(panels.overlay_popup(base())).focusables().len(),
            2,
            "only Cancel and Yes are reachable, the base button is not"
        );
    }

    #[test]
    fn the_question_of_a_hidden_panel_is_not_drawn_and_does_not_block_the_window() {
        let mut panels = Panels::<()>::default();
        panels
            .register(Asker { asking: true }, Slot::Left)
            .expect("register");
        assert!(panels.has_popup(), "docked");

        let _ = panels.update(Message::ToggleCollapsed(id("asker")));

        assert!(!panels.has_popup(), "collapsed to its tab");
        let base = || -> Element<'static, ()> {
            iced::widget::column![
                crate::widgets::key_button::key_button(iced::widget::text("Base")).on_press(())
            ]
            .into()
        };
        assert_eq!(
            crate::dialogs::keys::harness::Ui::new(panels.overlay_popup(base()))
                .focusables()
                .len(),
            1,
            "the base is as it was"
        );

        let _ = panels.update(Message::ToggleCollapsed(id("asker")));
        assert!(panels.has_popup(), "docked again");
    }

    #[test]
    fn size_clamping_covers_every_slot() {
        for slot in Slot::ALL {
            assert_eq!(slot.clamp_size(f32::INFINITY), slot.default_size());
            assert_eq!(slot.clamp_size(0.0), slot.default_size());
            assert_eq!(slot.clamp_size(1.0), slot.min_size());
            assert_eq!(slot.clamp_size(1.0e6), slot.max_size());
            assert!(slot.min_size() <= slot.default_size());
            assert!(slot.default_size() <= slot.max_size());
        }
    }
}
