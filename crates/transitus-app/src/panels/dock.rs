//! The dock model: which panels are docked, collapsed, auto-hidden or focused, and how big each
//! slot is. Plain data and plain methods with no iced types, so every rule is unit tested here
//! and `view.rs` only turns a [`SlotPlan`] into widgets.
//!
//! # Rules
//!
//! - A left panel is *docked* when it is pinned, not collapsed, and its slot is visible. Docked
//!   panels occupy the slot's persistent area, so they resize the centre workspace.
//! - Every other left panel is an *edge tab* in the slot's thin strip: a collapsed pinned panel
//!   (a click expands it) or an unpinned, auto-hidden one (a click slides it in).
//! - An auto-hidden panel is shown as an *overlay* over the workspace while it is the overlay
//!   panel. The overlay never changes any slot's [`SlotPlan::extent`], so the workspace does not
//!   move. Only one overlay exists at a time.
//! - The bottom slot is a *drawer*: every bottom panel is a tab in the always-shown bottom strip
//!   and has no pin. A bottom panel is never docked: it auto-hides like an unpinned left one, so
//!   the open drawer, the *drawer panel*, is the overlay and floats over the workspace above the
//!   strip. Pin and collapse flags play no part.
//! - Pointing at an auto-hidden panel's edge tab opens it as a *hover* overlay without moving
//!   focus, and leaving the overlay closes it again. Focusing the panel (a click inside it, F6,
//!   a click on its tab) makes it stay open like one opened by click. A hover-opened drawer is
//!   replaced when the pointer reaches another bottom tab.
//! - Focus is either a panel or the workspace (`None`). Focusing an unpinned or bottom panel
//!   opens it as the overlay; moving focus anywhere else closes it again. A drawer opened from
//!   code has no focus and stays until it is dismissed or focus moves to another panel.
//! - A *blur* ([`Dock::blur`]) dismisses visual focus: focus returns to the workspace, a hover
//!   overlay closes (a click-opened one too when asked) and the open and active tabs are drawn
//!   plain ([`SlotPlan::quiet`]) until a tab or an overlay panel is used again.
//! - A slot the View preferences hide is inert: its plan is empty, nothing in it can be opened,
//!   focused or dropped on, and the overlay or focus that sat in it goes. Its saved flags stay.
//! - The slot sizes and the per-panel pin and collapse flags live in a [`PanelLayout`], the
//!   value that is persisted. An open overlay is transient and never saved.

use std::collections::BTreeSet;

use super::state::{FolderMode, OpenOn, PanelLayout, ViewPrefs};
use super::{PanelId, Slot};

/// Thickness of the edge strip that holds the tabs of non-docked panels.
pub const STRIP_THICKNESS: f32 = 26.0;

/// Thickness of the blank hover rail that stands in for the strip of a lone unpinned panel:
/// half the strip, so it takes less of the window.
pub const RAIL_THICKNESS: f32 = STRIP_THICKNESS / 2.0;

/// Why a registration was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DockError {
    /// A panel with this id is already registered.
    Duplicate(PanelId),
}

/// Which overlay a [`Dock::blur`] closes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CloseOverlay {
    Never,
    /// Only one the pointer opened.
    Hovered,
    /// Also one opened by a click or from code.
    Any,
}

/// What kind of edge tab a non-docked panel gets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TabKind {
    /// A pinned panel the user collapsed, or one in a hidden slot; clicking docks it.
    Collapsed,
    /// An unpinned panel; clicking slides it in as an overlay.
    AutoHide,
    /// A bottom panel; clicking or pointing at it opens it as the drawer overlay, clicking the
    /// open one closes it.
    Drawer,
}

/// One tab in a slot's edge strip.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tab {
    pub id: PanelId,
    pub kind: TabKind,
    /// The panel is currently shown as the overlay (for the bottom slot, the open drawer).
    pub open: bool,
    /// The bottom tab whose quick actions apply: the open drawer, else the one last shown or
    /// right-clicked, else the first. False for every other tab.
    pub active: bool,
}

/// What to draw for one slot.
#[derive(Clone, Debug, PartialEq)]
pub struct SlotPlan {
    pub slot: Slot,
    /// Docked panels in registration order; empty when the docked area is not shown and for the
    /// bottom slot, whose panels are never docked.
    pub docked: Vec<PanelId>,
    /// Non-docked panels in registration order; for the bottom slot every panel.
    pub tabs: Vec<Tab>,
    /// Width (left) or height (bottom) of the docked area.
    pub size: f32,
    /// The overlay panel if it belongs to this slot.
    pub overlay: Option<PanelId>,
    /// The overlay panel fills the window area above the strip instead of using its own size.
    pub expanded: bool,
    /// A blur held back the open and active looks of the tabs (see [`Dock::blur`]).
    pub quiet: bool,
}

impl SlotPlan {
    /// `tab` as it is drawn: open and active only while the plan is not [quiet](Self::quiet).
    pub fn drawn(&self, tab: &Tab) -> Tab {
        Tab {
            open: tab.open && !self.quiet,
            active: tab.active && !self.quiet,
            ..tab.clone()
        }
    }

    /// Whether the edge tabs show their titles: only in the bottom strip, which is wide enough;
    /// the left one shows icons alone.
    pub fn labelled(&self) -> bool {
        self.slot == Slot::Bottom
    }

    /// Thickness of the edge strip; a bare hover rail is thinner.
    pub fn strip_thickness(&self) -> f32 {
        if self.rail_hover_panel().is_some() {
            RAIL_THICKNESS
        } else {
            STRIP_THICKNESS
        }
    }

    /// The panel the whole strip opens by hover, when the strip is a bare rail: it holds one
    /// unpinned panel and shows no titles. A pinned but collapsed panel, a strip with titles
    /// (always the bottom one, whose tabs each open their own drawer by hover) and a strip of
    /// several tabs keep their per-tab behavior.
    pub fn rail_hover_panel(&self) -> Option<&PanelId> {
        match self.tabs.as_slice() {
            [tab] if !self.labelled() && tab.kind == TabKind::AutoHide => Some(&tab.id),
            _ => None,
        }
    }

    /// Space the slot takes from the window: the docked area plus the strip. The overlay is
    /// deliberately not counted.
    pub fn extent(&self) -> f32 {
        let docked = if self.docked.is_empty() {
            0.0
        } else {
            self.size
        };
        let strip = if self.tabs.is_empty() {
            0.0
        } else {
            self.strip_thickness()
        };
        docked + strip
    }

    /// Whether the slot holds any panel at all.
    pub fn is_empty(&self) -> bool {
        self.docked.is_empty() && self.tabs.is_empty()
    }
}

struct Entry {
    id: PanelId,
    slot: Slot,
    /// Where a bottom drawer's remembered height is kept; panels sharing a key share a size.
    size_key: String,
}

/// An in-progress resize drag. The first pointer position becomes the origin, so the model needs
/// no window geometry.
struct Drag {
    slot: Slot,
    origin: Option<f32>,
    start_size: f32,
    /// The drawer kind being resized when `slot` is the bottom one.
    size_key: Option<String>,
}

/// The dock state; see the module docs for the rules.
pub struct Dock {
    layout: PanelLayout,
    entries: Vec<Entry>,
    overlay: Option<PanelId>,
    /// The overlay was opened by pointing at its tab and nothing has focused it since.
    hover_opened: bool,
    focus: Option<PanelId>,
    /// The bottom panel last shown as the drawer, which the bottom slot shortcut reopens.
    last_drawer: Option<PanelId>,
    drag: Option<Drag>,
    /// The open drawer that fills the window area above the strip. Session state: it lasts until
    /// the drawer closes and never touches the saved size.
    expanded: Option<PanelId>,
    /// A blur held back the open and active tab looks; a tab or an overlay panel being used
    /// again ends it.
    quiet: bool,
}

impl Default for Dock {
    fn default() -> Self {
        Self::new(PanelLayout::default())
    }
}

impl Dock {
    pub fn new(layout: PanelLayout) -> Self {
        Self {
            layout: layout.sanitized(),
            entries: Vec::new(),
            overlay: None,
            hover_opened: false,
            focus: None,
            last_drawer: None,
            drag: None,
            expanded: None,
            quiet: false,
        }
    }

    /// Replaces the persisted preferences, for example after loading the saved file. Panels that
    /// are already registered pick the new flags up immediately.
    pub fn apply_layout(&mut self, layout: PanelLayout) {
        self.layout = layout.sanitized();
        self.normalize();
    }

    /// Drops the saved preferences of `id`; every other flag, the focus and the overlay stay.
    pub fn forget(&mut self, id: &PanelId) {
        self.layout.forget(id);
        self.normalize();
    }

    /// The preferences to persist.
    pub fn layout(&self) -> &PanelLayout {
        &self.layout
    }

    /// Registers `id` in `slot`. Its pinned and collapsed flags come from the persisted layout,
    /// or are pinned and expanded for a panel never seen before. A bottom drawer's height is
    /// remembered under `size_key`.
    pub fn register(&mut self, id: PanelId, slot: Slot, size_key: String) -> Result<(), DockError> {
        if self.entry(&id).is_some() {
            return Err(DockError::Duplicate(id));
        }
        self.entries.push(Entry { id, slot, size_key });
        Ok(())
    }

    /// The height of the bottom drawer `id`: its kind's saved one, else the bottom slot's.
    pub fn drawer_size(&self, id: &PanelId) -> f32 {
        match self.size_key_of(id) {
            Some(key) => self.layout.drawer_size(key),
            None => Slot::Bottom.clamp_size(self.layout.bottom.size),
        }
    }

    /// The size key of the drawer the bottom slot shows: the open drawer's, else the active one's.
    fn bottom_size_key(&self) -> Option<&str> {
        self.active_drawer().and_then(|id| self.size_key_of(id))
    }

    fn size_key_of(&self, id: &PanelId) -> Option<&str> {
        self.entry(id).map(|entry| entry.size_key.as_str())
    }

    /// The size `slot` is drawn at; the bottom slot's is that of its open or active drawer.
    fn slot_size(&self, slot: Slot) -> f32 {
        match slot {
            Slot::Bottom => self
                .active_drawer()
                .map_or(self.layout.bottom.size, |id| self.drawer_size(id)),
            Slot::Left => self.layout.slot(slot).size,
        }
    }

    fn set_slot_size(&mut self, slot: Slot, key: Option<&str>, size: f32) {
        match key {
            Some(key) if slot == Slot::Bottom => self.layout.set_drawer_size(key, size),
            _ => self.layout.slot_mut(slot).size = size,
        }
    }

    /// Removes `id`, closing the drawer if it was the drawer panel. Its saved preferences are
    /// kept for the next time it registers.
    #[allow(
        dead_code,
        reason = "API for panels registered later (per-session panels)"
    )]
    pub fn unregister(&mut self, id: &PanelId) {
        self.entries.retain(|entry| entry.id != *id);
        if self.last_drawer.as_ref() == Some(id) {
            self.last_drawer = None;
        }
        self.normalize();
    }

    pub fn is_registered(&self, id: &PanelId) -> bool {
        self.entry(id).is_some()
    }

    pub fn slot_of(&self, id: &PanelId) -> Option<Slot> {
        self.entry(id).map(|entry| entry.slot)
    }

    pub fn is_pinned(&self, id: &PanelId) -> bool {
        self.layout.panel(id).pinned
    }

    pub fn is_collapsed(&self, id: &PanelId) -> bool {
        self.layout.panel(id).collapsed
    }

    /// Whether the drawer panel `id` closes the drawer once an action in it was attempted.
    pub fn close_on_action(&self, id: &PanelId) -> bool {
        self.layout.panel(id).close_on_action
    }

    /// Sets [`close_on_action`](Self::close_on_action) of a bottom panel; other panels have no
    /// drawer to close.
    pub fn set_close_on_action(&mut self, id: &PanelId, on: bool) {
        if self.slot_of(id) == Some(Slot::Bottom) {
            self.layout.panel_mut(id).close_on_action = on;
        }
    }

    #[allow(dead_code, reason = "API for panels registered later")]
    pub fn is_slot_visible(&self, slot: Slot) -> bool {
        self.layout.slot(slot).visible
    }

    /// Whether the View preferences show `slot`. A hidden slot behaves as if it held no panels:
    /// nothing is drawn or focused, no overlay opens and no chord, hover or drop reaches it. Its
    /// preferences are kept for when it is shown again.
    pub fn slot_shown(&self, slot: Slot) -> bool {
        self.layout.view.shows_slot(slot)
    }

    /// Applies the View preferences; an overlay or focus in a slot that is now hidden goes.
    pub fn set_view(&mut self, view: ViewPrefs) {
        self.layout.view = view;
        self.normalize();
    }

    /// Whether `id` occupies its slot's persistent area: a pinned, expanded left panel in a
    /// visible slot. Bottom panels are never docked.
    pub fn is_docked(&self, id: &PanelId) -> bool {
        self.entry(id).is_some_and(|entry| {
            let pref = self.layout.panel(id);
            entry.slot == Slot::Left
                && pref.pinned
                && !pref.collapsed
                && self.layout.slot(entry.slot).visible
                && self.slot_shown(entry.slot)
        })
    }

    /// The bottom panel shown as the overlay, the open drawer.
    pub fn drawer(&self) -> Option<&PanelId> {
        self.overlay
            .as_ref()
            .filter(|id| self.slot_of(id) == Some(Slot::Bottom))
    }

    /// The bottom panel that counts as selected, open or not: the open drawer, else the one last
    /// shown or activated, else the first bottom panel.
    pub fn active_drawer(&self) -> Option<&PanelId> {
        self.drawer().or(self.last_drawer.as_ref()).or_else(|| {
            self.entries
                .iter()
                .find(|entry| entry.slot == Slot::Bottom)
                .map(|entry| &entry.id)
        })
    }

    /// Makes the bottom panel `id` the active one without opening the drawer. An open drawer
    /// switches to it; focus stays where it is.
    pub fn activate_drawer(&mut self, id: &PanelId) {
        if self.slot_of(id) != Some(Slot::Bottom) || !self.slot_shown(Slot::Bottom) {
            return;
        }
        self.quiet = false;
        if self.drawer().is_some() {
            self.open_drawer(id);
        } else {
            self.last_drawer = Some(id.clone());
        }
    }

    /// Opens the bottom panel `id` as the drawer, replacing any overlay. Focus stays where it is
    /// unless it was on the overlay this replaces, and the drawer stays open until it is
    /// dismissed or focus moves to another panel.
    pub fn open_drawer(&mut self, id: &PanelId) {
        if self.slot_of(id) != Some(Slot::Bottom) || !self.slot_shown(Slot::Bottom) {
            return;
        }
        self.overlay = Some(id.clone());
        self.hover_opened = false;
        self.quiet = false;
        self.normalize();
    }

    /// Closes the drawer; focus on it returns to the workspace.
    pub fn close_drawer(&mut self) {
        if self.drawer().is_some() {
            self.dismiss_overlay();
        }
    }

    /// Whether the open drawer `id` fills the window area above the strip.
    pub fn is_expanded(&self, id: &PanelId) -> bool {
        self.expanded.as_ref() == Some(id)
    }

    /// Switches the open drawer `id` between its own size and the whole area above the strip;
    /// does nothing for a panel that is not the open drawer.
    pub fn toggle_expanded(&mut self, id: &PanelId) {
        if self.drawer() != Some(id) {
            return;
        }
        self.expanded = (!self.is_expanded(id)).then(|| id.clone());
    }

    /// Whether `id` slides in as the overlay instead of being docked: an unpinned left panel or
    /// any bottom panel.
    fn auto_hides(&self, id: &PanelId) -> bool {
        match self.slot_of(id) {
            Some(slot) if !self.slot_shown(slot) => false,
            Some(Slot::Left) => !self.is_pinned(id),
            Some(Slot::Bottom) => true,
            None => false,
        }
    }

    /// The panel currently shown as the overlay.
    #[allow(dead_code, reason = "API for panels registered later")]
    pub fn overlay(&self) -> Option<&PanelId> {
        self.overlay.as_ref()
    }

    /// The focused panel, or `None` when the workspace has focus.
    pub fn focus(&self) -> Option<&PanelId> {
        self.focus.as_ref()
    }

    /// Every panel the user can currently see: docked panels and the overlay.
    pub fn visible_panels(&self) -> BTreeSet<PanelId> {
        self.entries
            .iter()
            .filter(|entry| self.is_docked(&entry.id))
            .map(|entry| entry.id.clone())
            .chain(self.overlay.clone())
            .collect()
    }

    /// What to draw for `slot`.
    pub fn plan(&self, slot: Slot) -> SlotPlan {
        if !self.slot_shown(slot) {
            return SlotPlan {
                slot,
                docked: Vec::new(),
                tabs: Vec::new(),
                size: self.slot_size(slot),
                overlay: None,
                expanded: false,
                quiet: self.quiet,
            };
        }
        let mut docked = Vec::new();
        let mut tabs = Vec::new();
        let active = if slot == Slot::Bottom {
            self.active_drawer()
        } else {
            None
        };
        for entry in self.entries.iter().filter(|entry| entry.slot == slot) {
            if self.is_docked(&entry.id) {
                docked.push(entry.id.clone());
                continue;
            }
            tabs.push(Tab {
                id: entry.id.clone(),
                kind: match slot {
                    Slot::Bottom => TabKind::Drawer,
                    Slot::Left if self.is_pinned(&entry.id) => TabKind::Collapsed,
                    Slot::Left => TabKind::AutoHide,
                },
                open: self.overlay.as_ref() == Some(&entry.id),
                active: active == Some(&entry.id),
            });
        }
        let overlay = self
            .overlay
            .clone()
            .filter(|id| self.slot_of(id) == Some(slot));
        let expanded = overlay.is_some() && overlay == self.expanded;
        SlotPlan {
            slot,
            docked,
            tabs,
            size: self.slot_size(slot),
            overlay,
            expanded,
            quiet: self.quiet,
        }
    }

    /// Chooses whether the pointer or a click opens the auto-hiding panels of `slot`.
    pub fn set_open_on(&mut self, slot: Slot, open_on: OpenOn) {
        self.layout.set_open_on(slot, open_on);
    }

    /// Chooses how the session list's folders start.
    pub fn set_folder_mode(&mut self, mode: FolderMode) {
        self.layout.folder_mode = mode;
    }

    /// Pins (docks) or unpins (auto-hides) the left panel `id`. Pinning also expands the panel
    /// and shows its slot. Unpinning the focused panel keeps it open as the overlay until focus
    /// moves away. Bottom panels have no pin.
    pub fn set_pinned(&mut self, id: &PanelId, pinned: bool) {
        let Some(slot) = self.slot_of(id).filter(|slot| *slot != Slot::Bottom) else {
            return;
        };
        self.layout.panel_mut(id).pinned = pinned;
        if pinned {
            self.reveal(id, slot);
        } else if self.focus.as_ref() == Some(id) {
            self.overlay = Some(id.clone());
        }
        self.normalize();
    }

    /// Collapses a pinned panel to an edge tab, or expands it again. For an unpinned panel this
    /// closes its overlay, and for a bottom panel it closes or opens the drawer on it.
    pub fn toggle_collapsed(&mut self, id: &PanelId) {
        let Some(slot) = self.slot_of(id) else { return };
        if !self.slot_shown(slot) {
            return;
        }
        if slot == Slot::Bottom {
            if self.drawer() == Some(id) {
                self.close_drawer();
            } else {
                self.open_drawer(id);
            }
            return;
        }
        if self.is_pinned(id) {
            if self.is_collapsed(id) {
                self.reveal(id, slot);
            } else {
                self.layout.panel_mut(id).collapsed = true;
            }
        } else if self.overlay.as_ref() == Some(id) {
            self.overlay = None;
        }
        self.normalize();
    }

    /// Shows or hides the left slot's docked area; its edge strip stays. For the bottom slot it
    /// closes the open drawer, or else opens and focuses the drawer last used (the first bottom
    /// panel when none was).
    pub fn toggle_slot(&mut self, slot: Slot) {
        if !self.slot_shown(slot) {
            return;
        }
        if slot == Slot::Bottom {
            if self.drawer().is_some() {
                self.close_drawer();
            } else if let Some(id) = self.last_drawer.clone().or_else(|| self.first_in(slot)) {
                self.set_focus(Some(&id));
            }
            return;
        }
        let visible = !self.layout.slot(slot).visible;
        self.layout.slot_mut(slot).visible = visible;
        if !visible
            && self
                .overlay
                .as_ref()
                .is_some_and(|id| self.slot_of(id) == Some(slot))
        {
            self.overlay = None;
        }
        self.normalize();
    }

    /// The user clicked the edge tab of `id`: a pinned panel docks and takes focus, an
    /// auto-hidden one (a bottom tab included) opens as the overlay and takes focus, or closes
    /// if it already is open, unless the pointer opened it.
    pub fn tab_clicked(&mut self, id: &PanelId) {
        if !self.is_registered(id) || self.in_hidden_slot(id) {
            return;
        }
        self.quiet = false;
        if self.auto_hides(id) && self.overlay.as_ref() == Some(id) {
            if self.hover_opened {
                // Clicking the tab of an overlay the pointer opened keeps it open.
                self.set_focus(Some(id));
            } else {
                self.dismiss_overlay();
            }
        } else {
            self.set_focus(Some(id));
        }
    }

    /// The pointer reached the edge tab of `id`: an auto-hidden panel opens as the overlay
    /// without taking focus. Does nothing for any other panel, for a slot that opens on a click
    /// ([`OpenOn::Click`]), or while another panel's overlay is open, except that a drawer the
    /// pointer opened gives way to the bottom tab it moves to.
    pub fn hover_open(&mut self, id: &PanelId) {
        let opens_on_hover = self
            .slot_of(id)
            .is_some_and(|slot| self.layout.open_on(slot) == OpenOn::Hover);
        if !opens_on_hover || !self.auto_hides(id) {
            return;
        }
        let replaces_drawer =
            self.hover_opened && self.drawer().is_some() && self.slot_of(id) == Some(Slot::Bottom);
        if self.overlay.is_none() || replaces_drawer {
            self.overlay = Some(id.clone());
            self.hover_opened = true;
            self.quiet = false;
            self.normalize();
        }
    }

    /// The pointer left the overlay: closes it when the pointer opened it and nothing has
    /// focused it since.
    pub fn hover_close(&mut self) {
        if self.hover_opened && self.focus.as_ref() != self.overlay.as_ref() {
            self.overlay = None;
            self.normalize();
        }
    }

    /// Moves focus to `target` (a panel) or to the workspace (`None`). Focusing an unpinned or
    /// bottom panel opens it as the overlay; any other overlay closes. A pinned panel that is
    /// not docked is expanded first.
    pub fn set_focus(&mut self, target: Option<&PanelId>) {
        self.move_focus(target, false);
    }

    /// [`set_focus`](Self::set_focus) for a press in a docked panel while the overlay must stay:
    /// focus moves to `target` and the overlay is left as it was. Only a docked `target` keeps
    /// it; any other target takes over as in `set_focus`.
    pub fn set_focus_keeping_overlay(&mut self, target: Option<&PanelId>) {
        self.move_focus(target, true);
    }

    fn move_focus(&mut self, target: Option<&PanelId>, keep_overlay: bool) {
        if target.is_some_and(|id| self.in_hidden_slot(id)) {
            return;
        }
        let target = target.filter(|id| self.is_registered(id));
        let kept = (keep_overlay && target.is_some_and(|id| self.is_docked(id)))
            .then(|| (self.overlay.clone(), self.hover_opened));
        self.overlay = None;
        self.hover_opened = false;
        if let Some(id) = target
            && !self.is_docked(id)
        {
            match self.slot_of(id) {
                Some(Slot::Left) if self.is_pinned(id) => self.reveal(id, Slot::Left),
                _ => {
                    self.overlay = Some(id.clone());
                    self.quiet = false;
                }
            }
        }
        if let Some((overlay, hover_opened)) = kept {
            self.overlay = overlay;
            self.hover_opened = hover_opened;
        }
        self.focus = target.cloned();
        self.normalize();
    }

    /// Whether `id` is on screen: docked or the overlay.
    pub fn is_visible(&self, id: &PanelId) -> bool {
        self.is_docked(id) || self.overlay.as_ref() == Some(id)
    }

    /// Cycles focus through the docked panels and the auto-hidden ones (the bottom panels among
    /// them), in registration order, and then the workspace.
    pub fn cycle_focus(&mut self, backwards: bool) {
        let candidates: Vec<PanelId> = self
            .entries
            .iter()
            .filter(|entry| self.is_docked(&entry.id) || self.auto_hides(&entry.id))
            .map(|entry| entry.id.clone())
            .collect();
        // Position 0 is the workspace, position n + 1 is candidate n.
        let count = candidates.len() + 1;
        let current = self
            .focus
            .as_ref()
            .and_then(|focus| candidates.iter().position(|id| id == focus))
            .map_or(0, |index| index + 1);
        let next = if backwards {
            (current + count - 1) % count
        } else {
            (current + 1) % count
        };
        let target = next.checked_sub(1).and_then(|index| candidates.get(index));
        self.set_focus(target);
    }

    /// Closes the overlay (the open drawer included), returning focus to the workspace if the
    /// overlay held it.
    pub fn dismiss_overlay(&mut self) {
        self.overlay = None;
        self.hover_opened = false;
        self.normalize();
    }

    /// Dismisses visual focus. Focus returns to the workspace unless `keep_focus`, and the
    /// overlay closes as `close` says. The open and active tabs are drawn plain until a tab or
    /// an overlay panel is used again, so a drawer that stays open no longer stands out.
    pub fn blur(&mut self, close: CloseOverlay, keep_focus: bool) {
        let closes = match close {
            CloseOverlay::Never => false,
            CloseOverlay::Hovered => self.hover_opened,
            CloseOverlay::Any => true,
        };
        if closes {
            self.overlay = None;
            self.hover_opened = false;
        }
        if !keep_focus {
            self.focus = None;
        }
        self.quiet = true;
        self.normalize();
    }

    /// Starts a resize drag of `slot`'s docked area; for the bottom slot, of the open drawer.
    pub fn begin_resize(&mut self, slot: Slot) {
        let size_key = match slot {
            Slot::Bottom => self.bottom_size_key().map(str::to_owned),
            Slot::Left => None,
        };
        self.drag = Some(Drag {
            slot,
            origin: None,
            start_size: self.slot_size(slot),
            size_key,
        });
    }

    /// The slot being resized, if a drag is in progress.
    pub fn resizing(&self) -> Option<Slot> {
        self.drag.as_ref().map(|drag| drag.slot)
    }

    /// Continues the drag with the pointer coordinate along the slot's axis (x for the side
    /// slots, y for the bottom slot). The size is clamped to the slot's bounds.
    pub fn resize_to(&mut self, coordinate: f32) {
        let Some(drag) = self.drag.as_mut() else {
            return;
        };
        if !coordinate.is_finite() {
            return;
        }
        let origin = *drag.origin.get_or_insert(coordinate);
        let delta = coordinate - origin;
        // Dragging the left handle right grows the slot; the bottom handle grows it
        // when dragged towards the window's centre (up).
        let signed = match drag.slot {
            Slot::Left => delta,
            Slot::Bottom => -delta,
        };
        let slot = drag.slot;
        // Not `clamp_size`: that treats a non-positive value as "unset", but a drag past the
        // edge means "as small as allowed".
        let size = (drag.start_size + signed).clamp(slot.min_size(), slot.max_size());
        let key = drag.size_key.clone();
        self.set_slot_size(slot, key.as_deref(), size);
    }

    /// Grows (positive `delta`) or shrinks `slot`'s docked area by `delta` logical pixels, the
    /// keyboard's counterpart of a drag, clamped to the slot's bounds. Does nothing while a
    /// drag is in progress or when the slot has no divider: no docked left panel, no open
    /// drawer. Returns whether the size changed.
    pub fn resize_by(&mut self, slot: Slot, delta: f32) -> bool {
        let divider = match slot {
            Slot::Left => !self.plan(slot).docked.is_empty(),
            Slot::Bottom => self.drawer().is_some() && self.expanded.is_none(),
        };
        if self.drag.is_some() || !delta.is_finite() || !divider {
            return false;
        }
        let current = self.slot_size(slot);
        let size = (current + delta).clamp(slot.min_size(), slot.max_size());
        let key = self.bottom_size_key().map(str::to_owned);
        self.set_slot_size(slot, key.as_deref(), size);
        size != current
    }

    /// Ends the drag; returns whether one was in progress.
    pub fn end_resize(&mut self) -> bool {
        self.drag.take().is_some()
    }

    fn entry(&self, id: &PanelId) -> Option<&Entry> {
        self.entries.iter().find(|entry| entry.id == *id)
    }

    /// Whether `id` is registered in a slot the View preferences hide.
    fn in_hidden_slot(&self, id: &PanelId) -> bool {
        self.slot_of(id).is_some_and(|slot| !self.slot_shown(slot))
    }

    fn first_in(&self, slot: Slot) -> Option<PanelId> {
        self.entries
            .iter()
            .find(|entry| entry.slot == slot)
            .map(|entry| entry.id.clone())
    }

    /// Expands `id` and shows its slot so a newly pinned or clicked panel actually appears.
    fn reveal(&mut self, id: &PanelId, slot: Slot) {
        if !self.slot_shown(slot) {
            return;
        }
        self.layout.panel_mut(id).collapsed = false;
        self.layout.slot_mut(slot).visible = true;
    }

    /// Restores the invariants after any change: the overlay is a registered, non-docked panel
    /// and focus is on something the user can see. Remembers the drawer shown.
    fn normalize(&mut self) {
        if let Some(id) = self.overlay.clone()
            && (!self.is_registered(&id) || self.is_docked(&id) || self.in_hidden_slot(&id))
        {
            self.overlay = None;
        }
        self.hover_opened &= self.overlay.is_some();
        if self.expanded.as_ref() != self.drawer() {
            self.expanded = None;
        }
        if let Some(id) = self.drawer() {
            self.last_drawer = Some(id.clone());
        }
        if let Some(id) = self.focus.clone()
            && !self.is_visible(&id)
        {
            self.focus = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::panels::state::ViewItem;

    fn id(name: &str) -> PanelId {
        PanelId::new(name)
    }

    fn dock_with(panels: &[(&str, Slot)]) -> Dock {
        let mut dock = Dock::default();
        for (name, slot) in panels {
            dock.register(id(name), *slot, name.to_string())
                .expect("register");
        }
        dock
    }

    #[test]
    fn a_registered_panel_is_docked_in_its_slot_and_can_collapse() {
        let mut dock = dock_with(&[("tree", Slot::Left)]);
        assert!(dock.is_docked(&id("tree")));
        assert_eq!(dock.plan(Slot::Left).docked, vec![id("tree")]);
        assert!(dock.plan(Slot::Bottom).is_empty());

        dock.toggle_collapsed(&id("tree"));

        let plan = dock.plan(Slot::Left);
        assert!(plan.docked.is_empty());
        assert_eq!(
            plan.tabs,
            vec![Tab {
                id: id("tree"),
                kind: TabKind::Collapsed,
                open: false,
                active: false,
            }]
        );
        assert_eq!(
            plan.extent(),
            STRIP_THICKNESS,
            "only the thin strip remains"
        );

        dock.toggle_collapsed(&id("tree"));
        assert!(dock.is_docked(&id("tree")));
    }

    #[test]
    fn a_duplicate_id_is_refused() {
        let mut dock = dock_with(&[("tree", Slot::Left)]);
        assert_eq!(
            dock.register(id("tree"), Slot::Bottom, "tree".to_owned()),
            Err(DockError::Duplicate(id("tree")))
        );
        assert_eq!(dock.slot_of(&id("tree")), Some(Slot::Left));
    }

    #[test]
    fn unpinning_then_moving_focus_away_hides_the_panel_without_moving_the_workspace() {
        let mut dock = dock_with(&[("tree", Slot::Left)]);
        dock.set_focus(Some(&id("tree")));
        let docked_extent = dock.plan(Slot::Left).extent();

        dock.set_pinned(&id("tree"), false);

        // Unpinning the focused panel keeps it visible, as an overlay.
        assert_eq!(dock.overlay(), Some(&id("tree")));
        assert!(dock.visible_panels().contains(&id("tree")));
        let overlaid = dock.plan(Slot::Left);
        assert_eq!(overlaid.overlay, Some(id("tree")));
        assert_eq!(overlaid.extent(), RAIL_THICKNESS);
        assert!(overlaid.extent() < docked_extent);

        dock.set_focus(None);

        let hidden = dock.plan(Slot::Left);
        assert_eq!(dock.overlay(), None);
        assert!(!dock.visible_panels().contains(&id("tree")));
        assert_eq!(hidden.overlay, None);
        assert_eq!(
            hidden.extent(),
            overlaid.extent(),
            "showing or hiding the overlay never changes the space the slot takes"
        );
        assert_eq!(hidden.tabs[0].kind, TabKind::AutoHide);
    }

    #[test]
    fn an_auto_hide_tab_toggles_the_overlay_and_moving_focus_closes_it() {
        let mut dock = dock_with(&[("tree", Slot::Left), ("hosts", Slot::Left)]);
        dock.set_pinned(&id("tree"), false);
        dock.set_pinned(&id("hosts"), false);
        assert_eq!(dock.overlay(), None);

        dock.tab_clicked(&id("tree"));
        assert_eq!(dock.overlay(), Some(&id("tree")));
        assert_eq!(dock.focus(), Some(&id("tree")));

        // Opening another one replaces the overlay.
        dock.tab_clicked(&id("hosts"));
        assert_eq!(dock.overlay(), Some(&id("hosts")));

        // Clicking the open tab again closes it and drops focus.
        dock.tab_clicked(&id("hosts"));
        assert_eq!(dock.overlay(), None);
        assert_eq!(dock.focus(), None);
    }

    #[test]
    fn clicking_a_collapsed_pinned_tab_docks_and_focuses_it() {
        let mut dock = dock_with(&[("tree", Slot::Left)]);
        dock.toggle_collapsed(&id("tree"));

        dock.tab_clicked(&id("tree"));

        assert!(dock.is_docked(&id("tree")));
        assert_eq!(dock.focus(), Some(&id("tree")));
        assert_eq!(dock.overlay(), None);
    }

    #[test]
    fn pinning_a_panel_docks_it_and_reveals_a_hidden_slot() {
        let mut dock = dock_with(&[("tree", Slot::Left)]);
        dock.set_pinned(&id("tree"), false);
        dock.toggle_slot(Slot::Left);
        assert!(!dock.is_slot_visible(Slot::Left));

        dock.set_pinned(&id("tree"), true);

        assert!(dock.is_slot_visible(Slot::Left));
        assert!(dock.is_docked(&id("tree")));
    }

    #[test]
    fn hiding_a_slot_leaves_only_the_strip_and_toggling_restores_it() {
        let mut dock = dock_with(&[("tree", Slot::Left), ("bar", Slot::Left)]);
        let shown = dock.plan(Slot::Left);
        assert_eq!(shown.docked.len(), 2);
        assert_eq!(shown.extent(), shown.size);

        dock.toggle_slot(Slot::Left);
        let hidden = dock.plan(Slot::Left);
        assert!(hidden.docked.is_empty());
        assert_eq!(hidden.tabs.len(), 2);
        assert_eq!(hidden.extent(), STRIP_THICKNESS);

        dock.toggle_slot(Slot::Left);
        assert_eq!(dock.plan(Slot::Left).docked.len(), 2);
    }

    #[test]
    fn hiding_a_slot_closes_its_overlay_and_drops_focus_from_its_docked_panels() {
        let mut dock = dock_with(&[("tree", Slot::Left), ("hosts", Slot::Left)]);
        dock.set_pinned(&id("hosts"), false);
        dock.tab_clicked(&id("hosts"));
        dock.toggle_slot(Slot::Left);
        assert_eq!(dock.overlay(), None);
        assert_eq!(dock.focus(), None);

        dock.toggle_slot(Slot::Left);
        dock.set_focus(Some(&id("tree")));
        dock.toggle_slot(Slot::Left);
        assert_eq!(dock.focus(), None);
    }

    #[test]
    fn focus_cycles_through_visible_panels_and_the_workspace() {
        let mut dock = dock_with(&[
            ("tree", Slot::Left),
            ("hosts", Slot::Left),
            ("notes", Slot::Left),
        ]);
        dock.toggle_collapsed(&id("hosts"));
        dock.set_pinned(&id("notes"), false);

        let mut seen = Vec::new();
        for _ in 0..3 {
            dock.cycle_focus(false);
            seen.push(dock.focus().cloned());
        }
        // The collapsed pinned panel is skipped; the auto-hidden one is reachable and opens.
        assert_eq!(seen, vec![Some(id("tree")), Some(id("notes")), None]);
        assert_eq!(
            dock.overlay(),
            None,
            "leaving the auto-hidden panel closes it"
        );

        dock.cycle_focus(true);
        assert_eq!(dock.focus(), Some(&id("notes")));
        assert_eq!(dock.overlay(), Some(&id("notes")));
        dock.cycle_focus(true);
        assert_eq!(dock.focus(), Some(&id("tree")));
    }

    #[test]
    fn cycling_with_no_panels_keeps_focus_on_the_workspace() {
        let mut dock = Dock::default();
        dock.cycle_focus(false);
        dock.cycle_focus(true);
        assert_eq!(dock.focus(), None);
    }

    #[test]
    fn resizing_follows_the_pointer_and_stays_in_bounds() {
        let mut dock = dock_with(&[("tree", Slot::Left), ("cmd", Slot::Bottom)]);
        let start = dock.layout().left.size;

        dock.begin_resize(Slot::Left);
        assert_eq!(dock.resizing(), Some(Slot::Left));
        dock.resize_to(100.0);
        dock.resize_to(160.0);
        assert_eq!(dock.layout().left.size, start + 60.0);

        dock.resize_to(-1.0e6);
        assert_eq!(dock.layout().left.size, Slot::Left.min_size());
        dock.resize_to(1.0e6);
        assert_eq!(dock.layout().left.size, Slot::Left.max_size());
        assert!(dock.end_resize());
        assert!(!dock.end_resize());

        // The bottom edge grows when dragged up, and NaN input is ignored.
        let bottom = dock.layout().bottom.size;
        dock.begin_resize(Slot::Bottom);
        dock.resize_to(500.0);
        dock.resize_to(f32::NAN);
        dock.resize_to(470.0);
        assert_eq!(dock.plan(Slot::Bottom).size, bottom + 30.0);
    }

    #[test]
    fn resizing_without_a_drag_does_nothing() {
        let mut dock = dock_with(&[("tree", Slot::Left)]);
        let before = dock.layout().clone();
        dock.resize_to(300.0);
        assert_eq!(dock.layout(), &before);
    }

    #[test]
    fn preferences_apply_to_registered_and_later_registered_panels() {
        let mut saved = PanelLayout::default();
        saved.panel_mut(&id("tree")).pinned = false;
        saved.panel_mut(&id("late")).collapsed = true;
        saved.left.size = 333.0;

        let mut dock = dock_with(&[("tree", Slot::Left)]);
        dock.apply_layout(saved);
        dock.register(id("late"), Slot::Left, "late".to_owned())
            .expect("register");

        assert!(!dock.is_pinned(&id("tree")));
        assert!(dock.is_collapsed(&id("late")));
        assert_eq!(dock.plan(Slot::Left).size, 333.0);
    }

    #[test]
    fn the_layout_snapshot_round_trips_through_a_fresh_dock() {
        let mut dock = dock_with(&[("tree", Slot::Left), ("cmd", Slot::Bottom)]);
        dock.set_pinned(&id("tree"), false);
        dock.open_drawer(&id("cmd"));
        dock.toggle_slot(Slot::Left);
        dock.begin_resize(Slot::Left);
        dock.resize_to(10.0);
        dock.resize_to(50.0);
        dock.end_resize();

        let mut restored = Dock::new(dock.layout().clone());
        restored
            .register(id("tree"), Slot::Left, "tree".to_owned())
            .expect("register");
        restored
            .register(id("cmd"), Slot::Bottom, "cmd".to_owned())
            .expect("register");

        assert_eq!(restored.plan(Slot::Left), dock.plan(Slot::Left));
        assert_eq!(restored.drawer(), None, "an open drawer is transient");
        assert_eq!(dock.drawer(), Some(&id("cmd")));
        assert!(!restored.is_slot_visible(Slot::Left));
        assert_eq!(restored.layout(), dock.layout());
    }

    #[test]
    fn unregistering_clears_overlay_and_focus_but_keeps_preferences() {
        let mut dock = dock_with(&[("tree", Slot::Left)]);
        dock.set_pinned(&id("tree"), false);
        dock.tab_clicked(&id("tree"));

        dock.unregister(&id("tree"));

        assert_eq!(dock.overlay(), None);
        assert_eq!(dock.focus(), None);
        assert!(!dock.is_pinned(&id("tree")));
    }

    fn drawer_tabs(dock: &Dock) -> Vec<(String, bool)> {
        dock.plan(Slot::Bottom)
            .tabs
            .iter()
            .inspect(|tab| assert_eq!(tab.kind, TabKind::Drawer))
            .map(|tab| (tab.id.to_string(), tab.open))
            .collect()
    }

    fn tabs(open: Option<&str>) -> Vec<(String, bool)> {
        ["cmd", "bars", "scripts"]
            .into_iter()
            .map(|name| (name.to_owned(), Some(name) == open))
            .collect()
    }

    /// A dock whose drawer opens on hover, as most of these tests exercise; the default is a
    /// click.
    fn drawer_dock() -> Dock {
        let mut dock = click_drawer_dock();
        dock.set_open_on(Slot::Bottom, OpenOn::Hover);
        dock
    }

    fn click_drawer_dock() -> Dock {
        dock_with(&[
            ("tree", Slot::Left),
            ("cmd", Slot::Bottom),
            ("bars", Slot::Bottom),
            ("scripts", Slot::Bottom),
        ])
    }

    #[test]
    fn the_drawer_opens_on_a_click_by_default_and_the_session_list_on_hover() {
        let mut dock = click_drawer_dock();

        dock.hover_open(&id("cmd"));
        assert_eq!(
            dock.drawer(),
            None,
            "pointing at a drawer tab opens nothing"
        );

        dock.tab_clicked(&id("cmd"));
        assert_eq!(dock.drawer(), Some(&id("cmd")));
        assert_eq!(dock.focus(), Some(&id("cmd")), "a click opens and focuses");
        dock.hover_close();
        assert_eq!(dock.drawer(), Some(&id("cmd")), "leaving does not close it");
        dock.dismiss_overlay();

        dock.set_pinned(&id("tree"), false);
        dock.hover_open(&id("tree"));
        assert_eq!(
            dock.overlay(),
            Some(&id("tree")),
            "the session list opens on hover"
        );
    }

    #[test]
    fn a_slot_set_to_click_ignores_the_pointer_and_one_set_to_hover_follows_it() {
        let mut dock = click_drawer_dock();
        dock.set_pinned(&id("tree"), false);
        dock.set_open_on(Slot::Left, OpenOn::Click);

        dock.hover_open(&id("tree"));
        assert_eq!(dock.overlay(), None, "the left slot waits for a click");
        dock.tab_clicked(&id("tree"));
        assert_eq!(dock.overlay(), Some(&id("tree")));
        assert_eq!(dock.focus(), Some(&id("tree")));
        dock.tab_clicked(&id("tree"));
        assert_eq!(dock.overlay(), None, "a second click closes it");

        dock.set_open_on(Slot::Bottom, OpenOn::Hover);
        dock.hover_open(&id("bars"));
        assert_eq!(dock.drawer(), Some(&id("bars")));
    }

    #[test]
    fn a_blur_closes_by_its_rule_and_quiets_the_tabs_until_one_is_used() {
        let mut dock = click_drawer_dock();
        dock.tab_clicked(&id("cmd"));
        assert!(!dock.plan(Slot::Bottom).quiet);

        dock.blur(CloseOverlay::Hovered, false);
        assert_eq!(
            dock.drawer(),
            Some(&id("cmd")),
            "opened by a click, it stays"
        );
        assert_eq!(dock.focus(), None);
        assert!(dock.plan(Slot::Bottom).quiet);

        dock.tab_clicked(&id("bars"));
        assert!(!dock.plan(Slot::Bottom).quiet, "a tab was used");

        dock.blur(CloseOverlay::Never, true);
        assert_eq!(dock.drawer(), Some(&id("bars")));
        assert_eq!(dock.focus(), Some(&id("bars")), "focus kept on request");

        dock.blur(CloseOverlay::Any, true);
        assert_eq!(dock.drawer(), None);
        assert_eq!(dock.focus(), None, "focus does not stay on a closed drawer");

        dock.hover_open(&id("tree"));
        assert!(
            dock.plan(Slot::Left).quiet,
            "hovering a tab that opens nothing"
        );
    }

    #[test]
    fn bottom_panels_are_closed_drawer_tabs_that_open_switch_and_close_on_click() {
        let mut dock = drawer_dock();
        let closed = dock.plan(Slot::Bottom);
        assert!(closed.docked.is_empty());
        assert_eq!(drawer_tabs(&dock), tabs(None));
        assert_eq!(closed.extent(), STRIP_THICKNESS, "only the strip");

        dock.tab_clicked(&id("bars"));
        let open = dock.plan(Slot::Bottom);
        assert!(open.docked.is_empty(), "a drawer is never docked");
        assert_eq!(open.overlay, Some(id("bars")));
        assert_eq!(drawer_tabs(&dock), tabs(Some("bars")));
        assert_eq!(dock.overlay(), Some(&id("bars")));
        assert_eq!(dock.drawer(), Some(&id("bars")));
        assert_eq!(
            dock.focus(),
            Some(&id("bars")),
            "an opened panel takes focus"
        );

        dock.tab_clicked(&id("scripts"));
        assert_eq!(dock.drawer(), Some(&id("scripts")));
        assert_eq!(drawer_tabs(&dock), tabs(Some("scripts")));
        assert_eq!(dock.focus(), Some(&id("scripts")));

        dock.tab_clicked(&id("scripts"));
        assert_eq!(dock.drawer(), None);
        assert_eq!(drawer_tabs(&dock), tabs(None));
        assert_eq!(dock.focus(), None, "closing the drawer returns focus");
    }

    #[test]
    fn an_open_drawer_never_takes_space_from_the_workspace() {
        let strip = STRIP_THICKNESS;
        for how in ["click", "code", "hover", "focus"] {
            let mut dock = drawer_dock();
            match how {
                "click" => dock.tab_clicked(&id("cmd")),
                "code" => dock.open_drawer(&id("cmd")),
                "hover" => dock.hover_open(&id("cmd")),
                _ => dock.set_focus(Some(&id("cmd"))),
            }

            let plan = dock.plan(Slot::Bottom);
            assert_eq!(dock.drawer(), Some(&id("cmd")), "{how}");
            assert_eq!(
                plan.extent(),
                strip,
                "{how}: the workspace keeps its height"
            );
            assert!(plan.docked.is_empty(), "{how}");
            assert!(!dock.is_docked(&id("cmd")), "{how}");
            assert!(dock.visible_panels().contains(&id("cmd")), "{how}");
        }
    }

    #[test]
    fn hovering_a_drawer_tab_opens_it_without_focus_and_leaving_closes_it() {
        let mut dock = drawer_dock();

        dock.hover_open(&id("bars"));

        assert_eq!(dock.drawer(), Some(&id("bars")));
        assert_eq!(dock.focus(), None, "hover never takes the keys");
        assert_eq!(drawer_tabs(&dock), tabs(Some("bars")));

        dock.hover_close();

        assert_eq!(dock.drawer(), None);
        assert_eq!(dock.focus(), None);
    }

    #[test]
    fn pointing_at_another_drawer_tab_replaces_a_hover_opened_drawer_only() {
        let mut dock = drawer_dock();
        dock.hover_open(&id("cmd"));
        dock.hover_open(&id("bars"));
        assert_eq!(
            dock.drawer(),
            Some(&id("bars")),
            "hover moves along the strip"
        );
        dock.hover_close();
        assert_eq!(dock.drawer(), None, "and still counts as hover opened");

        dock.tab_clicked(&id("cmd"));
        dock.hover_open(&id("bars"));
        assert_eq!(dock.drawer(), Some(&id("cmd")), "a clicked drawer stays");

        let mut dock = drawer_dock();
        dock.open_drawer(&id("cmd"));
        dock.hover_open(&id("bars"));
        assert_eq!(
            dock.drawer(),
            Some(&id("cmd")),
            "so does one opened by code"
        );
    }

    #[test]
    fn a_drawer_never_replaces_the_overlay_of_a_left_panel_by_hover() {
        let mut dock = drawer_dock();
        dock.set_pinned(&id("tree"), false);
        dock.hover_open(&id("tree"));

        dock.hover_open(&id("cmd"));

        assert_eq!(dock.overlay(), Some(&id("tree")));
        assert_eq!(dock.drawer(), None);
    }

    #[test]
    fn focusing_a_hover_opened_drawer_keeps_it_and_escape_or_focus_elsewhere_closes_it() {
        let mut dock = drawer_dock();
        dock.hover_open(&id("cmd"));

        // A press inside the drawer focuses it.
        dock.set_focus(Some(&id("cmd")));
        dock.hover_close();
        assert_eq!(dock.drawer(), Some(&id("cmd")), "a press inside keeps it");
        assert_eq!(dock.focus(), Some(&id("cmd")));

        // Escape and a click on the backdrop dismiss the overlay.
        dock.dismiss_overlay();
        assert_eq!(dock.drawer(), None);
        assert_eq!(dock.focus(), None, "focus returns to the workspace");

        // F6 into the drawer keeps it as well; focus on the docked tree then closes it.
        dock.cycle_focus(false);
        dock.cycle_focus(false);
        assert_eq!(dock.focus(), Some(&id("cmd")));
        dock.hover_close();
        assert_eq!(dock.drawer(), Some(&id("cmd")), "F6 keeps it");
        dock.set_focus(Some(&id("tree")));
        assert_eq!(dock.drawer(), None, "focus moving on closes it");
        assert_eq!(dock.focus(), Some(&id("tree")));
    }

    #[test]
    fn focusing_a_docked_panel_can_leave_the_overlay_open_and_keeps_how_it_was_opened() {
        let mut dock = drawer_dock();
        dock.hover_open(&id("cmd"));

        dock.set_focus_keeping_overlay(Some(&id("tree")));

        assert_eq!(dock.drawer(), Some(&id("cmd")), "the drawer stays");
        assert_eq!(dock.focus(), Some(&id("tree")), "focus still moves");
        dock.hover_close();
        assert_eq!(dock.drawer(), None, "still the pointer's drawer");

        dock.open_drawer(&id("cmd"));
        dock.set_focus_keeping_overlay(Some(&id("tree")));
        dock.hover_close();
        assert_eq!(dock.drawer(), Some(&id("cmd")), "a drawer opened by code");

        dock.set_focus(Some(&id("tree")));
        assert_eq!(dock.drawer(), None, "plain set_focus closes it");
    }

    #[test]
    fn keeping_the_overlay_is_for_a_docked_target_only() {
        let mut dock = drawer_dock();
        dock.open_drawer(&id("cmd"));

        dock.set_focus_keeping_overlay(Some(&id("bars")));
        assert_eq!(
            dock.drawer(),
            Some(&id("bars")),
            "another drawer takes over"
        );

        dock.set_focus_keeping_overlay(None);
        assert_eq!(dock.drawer(), None, "the workspace closes it");
    }

    #[test]
    fn a_panel_is_visible_when_docked_or_the_overlay() {
        let mut dock = drawer_dock();
        assert!(dock.is_visible(&id("tree")));
        assert!(!dock.is_visible(&id("cmd")));

        dock.open_drawer(&id("cmd"));
        assert!(dock.is_visible(&id("cmd")));
        assert!(!dock.is_visible(&id("bars")));

        dock.toggle_collapsed(&id("tree"));
        assert!(!dock.is_visible(&id("tree")));
    }

    #[test]
    fn a_drawer_opened_from_code_keeps_focus_and_stays_until_dismissed() {
        let mut dock = drawer_dock();
        dock.set_focus(Some(&id("tree")));

        dock.open_drawer(&id("cmd"));
        assert_eq!(dock.drawer(), Some(&id("cmd")));
        assert_eq!(
            dock.focus(),
            Some(&id("tree")),
            "the docked tree keeps focus"
        );
        dock.open_drawer(&id("tree"));
        assert_eq!(dock.drawer(), Some(&id("cmd")), "a left panel is no drawer");

        dock.hover_close();
        assert_eq!(dock.drawer(), Some(&id("cmd")), "leaving does not close it");

        dock.close_drawer();
        assert_eq!(dock.drawer(), None);
        assert!(dock.is_docked(&id("tree")), "the left slot is untouched");
        assert_eq!(dock.focus(), Some(&id("tree")));

        dock.open_drawer(&id("scripts"));
        dock.dismiss_overlay();
        assert_eq!(dock.drawer(), None, "Escape or a click outside closes it");

        dock.open_drawer(&id("scripts"));
        dock.tab_clicked(&id("scripts"));
        assert_eq!(dock.drawer(), None, "its tab closes it");

        dock.set_pinned(&id("tree"), false);
        dock.set_focus(Some(&id("tree")));
        dock.close_drawer();
        assert_eq!(dock.overlay(), Some(&id("tree")), "no drawer to close");
    }

    #[test]
    fn unregistering_the_drawer_panel_closes_the_drawer() {
        let mut dock = drawer_dock();
        dock.tab_clicked(&id("cmd"));
        dock.unregister(&id("bars"));
        assert_eq!(
            dock.drawer(),
            Some(&id("cmd")),
            "another panel leaving keeps it"
        );

        dock.unregister(&id("cmd"));

        assert_eq!(dock.drawer(), None);
        assert_eq!(dock.focus(), None);
        dock.register(id("cmd"), Slot::Bottom, "cmd".to_owned())
            .expect("register");
        assert_eq!(dock.drawer(), None, "a returning panel does not reopen");
    }

    fn active_tabs(dock: &Dock) -> Vec<String> {
        dock.plan(Slot::Bottom)
            .tabs
            .into_iter()
            .filter(|tab| tab.active)
            .map(|tab| tab.id.as_str().to_owned())
            .collect()
    }

    #[test]
    fn right_clicking_a_drawer_tab_activates_it_without_opening_the_drawer() {
        let mut dock = click_drawer_dock();
        assert_eq!(
            dock.active_drawer(),
            Some(&id("cmd")),
            "the first by default"
        );
        assert_eq!(active_tabs(&dock), ["cmd"]);

        dock.activate_drawer(&id("bars"));

        assert_eq!(dock.active_drawer(), Some(&id("bars")));
        assert_eq!(active_tabs(&dock), ["bars"]);
        assert_eq!(dock.drawer(), None, "the drawer stays closed");
        assert_eq!(dock.focus(), None, "focus does not move");

        dock.toggle_slot(Slot::Bottom);
        assert_eq!(
            dock.drawer(),
            Some(&id("bars")),
            "the shortcut opens the active one"
        );
    }

    #[test]
    fn right_clicking_a_drawer_tab_switches_an_open_drawer_and_keeps_it_open() {
        let mut dock = click_drawer_dock();
        dock.tab_clicked(&id("cmd"));

        dock.activate_drawer(&id("bars"));

        assert_eq!(dock.drawer(), Some(&id("bars")));
        assert_eq!(active_tabs(&dock), ["bars"]);

        dock.activate_drawer(&id("tree"));
        assert_eq!(dock.drawer(), Some(&id("bars")), "a left panel is ignored");
    }

    #[test]
    fn the_active_drawer_follows_clicks_and_hovers_and_falls_back_when_it_goes() {
        let mut dock = drawer_dock();

        dock.tab_clicked(&id("scripts"));
        dock.close_drawer();
        assert_eq!(active_tabs(&dock), ["scripts"], "a click");

        dock.hover_open(&id("bars"));
        dock.hover_close();
        assert_eq!(active_tabs(&dock), ["bars"], "a hover-open");

        dock.unregister(&id("bars"));
        assert_eq!(active_tabs(&dock), ["cmd"], "the first bottom panel");
        assert!(dock.plan(Slot::Left).tabs.iter().all(|tab| !tab.active));

        dock.unregister(&id("cmd"));
        dock.unregister(&id("scripts"));
        assert_eq!(dock.active_drawer(), None);
    }

    #[test]
    fn the_bottom_slot_shortcut_closes_the_drawer_and_reopens_the_last_one() {
        let mut dock = drawer_dock();

        dock.toggle_slot(Slot::Bottom);
        assert_eq!(
            dock.drawer(),
            Some(&id("cmd")),
            "the first when none was used"
        );
        assert_eq!(dock.focus(), Some(&id("cmd")), "the keys go to the panel");

        dock.toggle_slot(Slot::Bottom);
        assert_eq!(dock.drawer(), None);

        dock.hover_open(&id("scripts"));
        dock.hover_close();
        dock.toggle_slot(Slot::Bottom);
        assert_eq!(dock.drawer(), Some(&id("scripts")), "the last one shown");
        dock.toggle_slot(Slot::Bottom);

        dock.unregister(&id("scripts"));
        dock.toggle_slot(Slot::Bottom);
        assert_eq!(dock.drawer(), Some(&id("cmd")), "a gone panel is forgotten");

        assert!(
            dock.is_slot_visible(Slot::Left),
            "the left slot is untouched"
        );
        assert!(dock.is_docked(&id("tree")));
    }

    #[test]
    fn toggling_the_expanded_drawer_twice_leaves_its_saved_size_untouched() {
        let mut dock = drawer_dock();
        dock.tab_clicked(&id("cmd"));
        assert!(dock.resize_by(Slot::Bottom, 24.0));
        let saved = dock.drawer_size(&id("cmd"));
        assert!(!dock.plan(Slot::Bottom).expanded);

        dock.toggle_expanded(&id("cmd"));
        assert!(dock.is_expanded(&id("cmd")));
        assert!(dock.plan(Slot::Bottom).expanded);
        assert_eq!(dock.drawer_size(&id("cmd")), saved);

        dock.toggle_expanded(&id("cmd"));
        assert!(!dock.is_expanded(&id("cmd")));
        assert!(!dock.plan(Slot::Bottom).expanded);
        assert_eq!(dock.plan(Slot::Bottom).size, saved);
    }

    #[test]
    fn only_the_open_drawer_expands_and_the_flag_ends_with_the_drawer() {
        let mut dock = drawer_dock();
        dock.toggle_expanded(&id("cmd"));
        assert!(!dock.is_expanded(&id("cmd")), "a closed drawer");

        dock.tab_clicked(&id("cmd"));
        dock.toggle_expanded(&id("bars"));
        assert!(!dock.is_expanded(&id("bars")), "not the open one");

        dock.toggle_expanded(&id("cmd"));
        dock.close_drawer();
        dock.tab_clicked(&id("cmd"));
        assert!(!dock.is_expanded(&id("cmd")), "closing collapses it");

        dock.toggle_expanded(&id("cmd"));
        dock.tab_clicked(&id("bars"));
        assert!(!dock.is_expanded(&id("cmd")), "another drawer replaces it");
        assert!(!dock.plan(Slot::Bottom).expanded);

        dock.toggle_expanded(&id("bars"));
        dock.unregister(&id("bars"));
        assert!(!dock.is_expanded(&id("bars")), "unregistering drops it");
    }

    #[test]
    fn an_expanded_drawer_has_no_divider_for_the_keyboard() {
        let mut dock = drawer_dock();
        dock.tab_clicked(&id("cmd"));
        dock.toggle_expanded(&id("cmd"));
        let saved = dock.drawer_size(&id("cmd"));

        assert!(!dock.resize_by(Slot::Bottom, 24.0));
        assert_eq!(dock.drawer_size(&id("cmd")), saved);

        dock.toggle_expanded(&id("cmd"));
        assert!(dock.resize_by(Slot::Bottom, 24.0));
    }

    #[test]
    fn the_drawer_height_resizes_within_bounds_and_is_remembered() {
        let mut dock = drawer_dock();
        let start = dock.layout().bottom.size;
        assert!(
            !dock.resize_by(Slot::Bottom, 24.0),
            "a closed drawer has no divider"
        );

        dock.tab_clicked(&id("cmd"));
        assert!(dock.resize_by(Slot::Bottom, 24.0));
        assert_eq!(dock.drawer_size(&id("cmd")), start + 24.0);
        dock.begin_resize(Slot::Bottom);
        dock.resize_to(0.0);
        dock.resize_to(-1.0e6);
        dock.end_resize();
        assert_eq!(dock.drawer_size(&id("cmd")), Slot::Bottom.max_size());

        let mut restored = Dock::new(dock.layout().clone());
        for (name, slot) in [("cmd", Slot::Bottom), ("bars", Slot::Bottom)] {
            restored
                .register(id(name), slot, name.to_string())
                .expect("register");
        }
        assert_eq!(restored.drawer(), None, "an open drawer is not restored");
        assert_eq!(restored.plan(Slot::Bottom).size, Slot::Bottom.max_size());
        assert_eq!(
            restored.drawer_size(&id("bars")),
            start,
            "another drawer keeps the starting height"
        );
    }

    #[test]
    fn each_drawer_remembers_its_own_height_by_drag_and_by_keyboard() {
        let mut dock = drawer_dock();
        let start = Slot::Bottom.default_size();
        assert_eq!(dock.plan(Slot::Bottom).size, start);

        dock.tab_clicked(&id("cmd"));
        dock.begin_resize(Slot::Bottom);
        dock.resize_to(300.0);
        dock.resize_to(250.0);
        dock.end_resize();
        let cmd = start + 50.0;
        assert_eq!(dock.plan(Slot::Bottom).size, cmd);

        dock.tab_clicked(&id("bars"));
        assert_eq!(
            dock.plan(Slot::Bottom).size,
            start,
            "bars still has the default"
        );
        assert!(dock.resize_by(Slot::Bottom, -20.0));
        let bars = start - 20.0;
        assert_eq!(dock.plan(Slot::Bottom).size, bars);

        dock.tab_clicked(&id("cmd"));
        assert_eq!(dock.plan(Slot::Bottom).size, cmd);
        dock.tab_clicked(&id("bars"));
        assert_eq!(dock.plan(Slot::Bottom).size, bars);
        assert_eq!(dock.drawer_size(&id("scripts")), start);

        // A closed drawer's strip keeps the size of the tab that is active.
        dock.close_drawer();
        assert_eq!(dock.plan(Slot::Bottom).size, bars);
        dock.activate_drawer(&id("cmd"));
        assert_eq!(dock.plan(Slot::Bottom).size, cmd);
    }

    #[test]
    fn a_resized_drawer_does_not_change_the_legacy_height_other_drawers_start_from() {
        let mut saved = PanelLayout::default();
        saved.bottom.size = 200.0;
        let mut dock = Dock::new(saved);
        for name in ["cmd", "bars"] {
            dock.register(id(name), Slot::Bottom, name.to_owned())
                .expect("register");
        }
        assert_eq!(dock.drawer_size(&id("cmd")), 200.0);
        assert_eq!(dock.drawer_size(&id("bars")), 200.0);

        dock.open_drawer(&id("cmd"));
        assert!(dock.resize_by(Slot::Bottom, 30.0));
        assert_eq!(dock.drawer_size(&id("cmd")), 230.0);
        assert_eq!(dock.drawer_size(&id("bars")), 200.0);
        assert_eq!(dock.layout().bottom.size, 200.0);
    }

    #[test]
    fn drawers_that_share_a_size_key_share_one_height() {
        let mut dock = Dock::default();
        for name in ["sftp:a", "sftp:b"] {
            dock.register(id(name), Slot::Bottom, "sftp".to_owned())
                .expect("register");
        }
        dock.register(id("cmd"), Slot::Bottom, "cmd".to_owned())
            .expect("register");

        dock.open_drawer(&id("sftp:a"));
        assert!(dock.resize_by(Slot::Bottom, 40.0));
        let tall = Slot::Bottom.default_size() + 40.0;
        dock.open_drawer(&id("sftp:b"));
        assert_eq!(dock.plan(Slot::Bottom).size, tall);
        dock.open_drawer(&id("cmd"));
        assert_eq!(dock.plan(Slot::Bottom).size, Slot::Bottom.default_size());
        assert_eq!(dock.layout().drawer_sizes.len(), 1);
    }

    #[test]
    fn f6_reaches_the_tree_then_every_bottom_panel_and_escape_or_focus_elsewhere_closes_it() {
        let mut dock = drawer_dock();

        let mut seen = Vec::new();
        for _ in 0..5 {
            dock.cycle_focus(false);
            seen.push((dock.focus().cloned(), dock.drawer().cloned()));
        }
        assert_eq!(
            seen,
            vec![
                (Some(id("tree")), None),
                (Some(id("cmd")), Some(id("cmd"))),
                (Some(id("bars")), Some(id("bars"))),
                (Some(id("scripts")), Some(id("scripts"))),
                (None, None),
            ],
            "each stop opens its drawer and leaving it closes it"
        );
        dock.cycle_focus(true);
        assert_eq!(dock.focus(), Some(&id("scripts")));

        // Escape from the drawer closes it and goes back to the workspace.
        dock.dismiss_overlay();
        assert_eq!(dock.focus(), None);
        assert_eq!(dock.drawer(), None);
        // Escape from a docked left panel keeps its focus, as before.
        dock.set_focus(Some(&id("tree")));
        dock.dismiss_overlay();
        assert_eq!(dock.focus(), Some(&id("tree")));
    }

    #[test]
    fn pin_and_collapse_flags_play_no_part_for_bottom_panels() {
        let mut saved = PanelLayout::default();
        *saved.panel_mut(&id("cmd")) = crate::panels::state::PanelPref {
            pinned: false,
            collapsed: true,
            ..Default::default()
        };
        let mut dock = Dock::new(saved);
        dock.register(id("cmd"), Slot::Bottom, "cmd".to_owned())
            .expect("register");
        assert_eq!(drawer_tabs(&dock), [("cmd".to_owned(), false)]);

        dock.tab_clicked(&id("cmd"));
        assert_eq!(dock.drawer(), Some(&id("cmd")));
        assert!(!dock.is_docked(&id("cmd")));
        dock.set_pinned(&id("cmd"), true);
        assert!(!dock.is_pinned(&id("cmd")), "bottom panels have no pin");

        dock.toggle_collapsed(&id("cmd"));
        assert_eq!(dock.drawer(), None);
        assert_eq!(dock.focus(), None);
        dock.toggle_collapsed(&id("cmd"));
        assert_eq!(dock.drawer(), Some(&id("cmd")));
        assert_eq!(dock.focus(), None, "only a tab click or F6 takes focus");
    }

    /// `tree` and `hosts` unpinned (edge tabs), `log` in the bottom slot.
    fn auto_hide_dock() -> Dock {
        let mut dock = dock_with(&[
            ("tree", Slot::Left),
            ("hosts", Slot::Left),
            ("log", Slot::Bottom),
        ]);
        dock.set_pinned(&id("tree"), false);
        dock.set_pinned(&id("hosts"), false);
        dock
    }

    #[test]
    fn hovering_an_auto_hide_tab_opens_the_overlay_without_taking_focus() {
        let mut dock = auto_hide_dock();

        dock.hover_open(&id("tree"));

        assert_eq!(dock.overlay(), Some(&id("tree")));
        assert_eq!(dock.focus(), None);
        assert!(dock.plan(Slot::Left).tabs[0].open);
        assert_eq!(
            dock.plan(Slot::Left).extent(),
            STRIP_THICKNESS,
            "the workspace does not move"
        );
    }

    #[test]
    fn only_the_bottom_strip_shows_titles_and_every_strip_has_the_icon_thickness() {
        let dock = dock_with(&[("tree", Slot::Left), ("log", Slot::Bottom)]);

        assert!(!dock.plan(Slot::Left).labelled());
        assert!(dock.plan(Slot::Bottom).labelled());
        assert_eq!(dock.plan(Slot::Left).strip_thickness(), STRIP_THICKNESS);
        assert_eq!(dock.plan(Slot::Bottom).strip_thickness(), STRIP_THICKNESS);
    }

    #[test]
    fn only_a_lone_unpinned_left_panel_without_titles_makes_the_strip_a_hover_rail() {
        let mut dock = dock_with(&[("tree", Slot::Left), ("log", Slot::Bottom)]);
        assert_eq!(dock.plan(Slot::Left).rail_hover_panel(), None, "docked");

        dock.toggle_collapsed(&id("tree"));
        assert_eq!(dock.plan(Slot::Left).rail_hover_panel(), None, "collapsed");

        dock.toggle_collapsed(&id("tree"));
        dock.set_pinned(&id("tree"), false);
        assert_eq!(dock.plan(Slot::Left).rail_hover_panel(), Some(&id("tree")));
        assert_eq!(dock.plan(Slot::Bottom).rail_hover_panel(), None, "bottom");
    }

    #[test]
    fn the_unpinned_hover_rail_is_half_as_thick_as_every_other_strip() {
        let mut dock = dock_with(&[("tree", Slot::Left), ("log", Slot::Bottom)]);
        dock.set_pinned(&id("tree"), false);

        let rail = dock.plan(Slot::Left);
        assert!(rail.rail_hover_panel().is_some());
        assert_eq!(rail.strip_thickness() * 2.0, STRIP_THICKNESS);
        assert_eq!(
            rail.extent(),
            RAIL_THICKNESS,
            "also what the workspace gives up"
        );
        assert_eq!(dock.plan(Slot::Bottom).strip_thickness(), STRIP_THICKNESS);

        dock.set_pinned(&id("tree"), true);
        dock.toggle_collapsed(&id("tree"));
        assert_eq!(dock.plan(Slot::Left).strip_thickness(), STRIP_THICKNESS);
        assert_eq!(
            auto_hide_dock().plan(Slot::Left).strip_thickness(),
            STRIP_THICKNESS
        );
    }

    #[test]
    fn a_left_strip_of_several_tabs_is_not_a_hover_rail() {
        let dock = auto_hide_dock();

        assert_eq!(dock.plan(Slot::Left).tabs.len(), 2);
        assert_eq!(dock.plan(Slot::Left).rail_hover_panel(), None);
    }

    #[test]
    fn hovering_a_pinned_collapsed_or_unknown_tab_opens_nothing() {
        let mut dock = dock_with(&[("tree", Slot::Left), ("log", Slot::Bottom)]);
        dock.hover_open(&id("tree"));
        assert_eq!(dock.overlay(), None, "pinned and docked");

        dock.toggle_collapsed(&id("tree"));
        dock.hover_open(&id("tree"));
        assert_eq!(dock.overlay(), None, "pinned and collapsed");

        dock.hover_open(&id("missing"));
        assert_eq!(dock.overlay(), None);
        assert_eq!(dock.drawer(), None);
    }

    #[test]
    fn leaving_the_overlay_closes_one_the_pointer_opened() {
        let mut dock = auto_hide_dock();
        dock.hover_open(&id("tree"));

        dock.hover_close();

        assert_eq!(dock.overlay(), None);
    }

    #[test]
    fn leaving_the_overlay_keeps_one_opened_by_click_or_f6() {
        let mut dock = auto_hide_dock();
        dock.tab_clicked(&id("tree"));
        dock.hover_close();
        assert_eq!(dock.overlay(), Some(&id("tree")), "opened by click");

        dock.set_focus(None);
        dock.cycle_focus(false);
        dock.hover_close();
        assert_eq!(dock.overlay(), Some(&id("tree")), "opened by F6");
    }

    #[test]
    fn focusing_a_hover_opened_overlay_makes_it_stay() {
        let mut dock = auto_hide_dock();
        dock.hover_open(&id("tree"));

        dock.set_focus(Some(&id("tree")));
        dock.hover_close();

        assert_eq!(dock.overlay(), Some(&id("tree")));
        assert_eq!(dock.focus(), Some(&id("tree")));
    }

    #[test]
    fn clicking_the_tab_of_a_hover_opened_overlay_keeps_it_open_and_a_second_click_closes_it() {
        let mut dock = auto_hide_dock();
        dock.hover_open(&id("tree"));

        dock.tab_clicked(&id("tree"));
        assert_eq!(dock.overlay(), Some(&id("tree")));
        assert_eq!(dock.focus(), Some(&id("tree")));

        dock.tab_clicked(&id("tree"));
        assert_eq!(dock.overlay(), None);
    }

    #[test]
    fn a_second_tab_does_not_replace_an_open_overlay_by_hover() {
        let mut dock = auto_hide_dock();
        dock.hover_open(&id("tree"));

        dock.hover_open(&id("hosts"));
        assert_eq!(dock.overlay(), Some(&id("tree")));

        dock.tab_clicked(&id("tree"));
        dock.hover_open(&id("hosts"));
        assert_eq!(dock.overlay(), Some(&id("tree")), "also while click-opened");
    }

    #[test]
    fn after_hover_closed_an_overlay_another_tab_can_open_by_hover() {
        let mut dock = auto_hide_dock();
        dock.hover_open(&id("tree"));
        dock.hover_close();

        dock.hover_open(&id("hosts"));

        assert_eq!(dock.overlay(), Some(&id("hosts")));
        dock.hover_close();
        assert_eq!(dock.overlay(), None);
    }

    #[test]
    fn forgetting_a_panel_drops_only_its_prefs() {
        let mut dock = dock_with(&[
            ("tree", Slot::Left),
            ("list", Slot::Left),
            ("gone", Slot::Left),
        ]);
        dock.set_pinned(&id("gone"), false);
        dock.set_pinned(&id("list"), false);
        dock.toggle_collapsed(&id("tree"));
        dock.set_focus(Some(&id("list")));
        assert_eq!(dock.overlay(), Some(&id("list")));

        dock.forget(&id("gone"));

        assert!(!dock.layout().panels.contains_key("gone"));
        assert!(!dock.is_pinned(&id("list")));
        assert!(dock.is_collapsed(&id("tree")));
        assert_eq!(dock.focus(), Some(&id("list")));
        assert_eq!(dock.overlay(), Some(&id("list")));
    }
    fn view_without(item: ViewItem) -> ViewPrefs {
        ViewPrefs::default().toggled(item)
    }

    fn three_panels() -> Dock {
        dock_with(&[
            ("tree", Slot::Left),
            ("scripts", Slot::Bottom),
            ("sftp", Slot::Bottom),
        ])
    }

    #[test]
    fn a_hidden_slot_plans_nothing_and_a_shown_one_comes_back_as_it_was() {
        for (item, slot, other) in [
            (ViewItem::SessionList, Slot::Left, Slot::Bottom),
            (ViewItem::Drawer, Slot::Bottom, Slot::Left),
        ] {
            let mut dock = three_panels();
            dock.set_pinned(&id("tree"), false);
            dock.activate_drawer(&id("sftp"));
            let before = (dock.plan(slot), dock.plan(other));
            assert!(!before.0.is_empty());

            dock.set_view(view_without(item));
            assert!(!dock.slot_shown(slot) && dock.slot_shown(other), "{item:?}");
            assert!(dock.plan(slot).is_empty(), "{item:?}");
            assert_eq!(dock.plan(slot).extent(), 0.0, "{item:?}");
            assert_eq!(dock.plan(other), before.1, "{item:?}: the other slot stays");
            assert!(
                dock.visible_panels()
                    .iter()
                    .all(|panel| dock.slot_of(panel) != Some(slot)),
                "{item:?}"
            );

            dock.set_view(ViewPrefs::default());
            assert_eq!(
                dock.plan(slot),
                before.0,
                "{item:?}: pinned flags and tab kept"
            );
        }
    }

    #[test]
    fn nothing_opens_or_takes_focus_in_a_hidden_slot() {
        let mut dock = three_panels();
        dock.set_view(view_without(ViewItem::SessionList).toggled(ViewItem::Drawer));
        let focus_before = dock.focus().cloned();

        dock.tab_clicked(&id("scripts"));
        dock.hover_open(&id("scripts"));
        dock.open_drawer(&id("scripts"));
        dock.activate_drawer(&id("sftp"));
        dock.set_focus(Some(&id("scripts")));
        dock.set_focus(Some(&id("tree")));
        dock.set_focus_keeping_overlay(Some(&id("tree")));
        dock.toggle_slot(Slot::Bottom);
        dock.toggle_slot(Slot::Left);
        dock.toggle_collapsed(&id("tree"));
        dock.toggle_collapsed(&id("scripts"));

        assert_eq!(dock.overlay(), None);
        assert_eq!(dock.focus().cloned(), focus_before);
        assert!(dock.visible_panels().is_empty());
        assert!(
            dock.layout().slot(Slot::Left).visible,
            "the saved flags are untouched"
        );
        assert!(!dock.is_collapsed(&id("tree")));
        assert_eq!(
            dock.active_drawer(),
            Some(&id("scripts")),
            "the active tab is untouched"
        );
        assert!(!dock.resize_by(Slot::Left, 10.0));
        assert!(!dock.resize_by(Slot::Bottom, 10.0));
    }

    #[test]
    fn focus_cycles_only_through_shown_panels_and_the_workspace() {
        let mut dock = three_panels();
        dock.set_view(view_without(ViewItem::Drawer));

        let mut seen = Vec::new();
        for _ in 0..3 {
            dock.cycle_focus(false);
            seen.push(dock.focus().cloned());
        }
        assert_eq!(seen, [Some(id("tree")), None, Some(id("tree"))]);
    }

    #[test]
    fn hiding_a_slot_closes_its_open_drawer_and_returns_its_focus_to_the_workspace() {
        let mut dock = three_panels();
        dock.set_focus(Some(&id("sftp")));
        assert_eq!(dock.drawer(), Some(&id("sftp")));
        assert_eq!(dock.focus(), Some(&id("sftp")));

        dock.set_view(view_without(ViewItem::Drawer));
        assert_eq!(dock.drawer(), None);
        assert_eq!(dock.focus(), None);

        dock.set_view(ViewPrefs::default());
        assert_eq!(dock.drawer(), None, "an overlay is not restored");
        assert_eq!(dock.active_drawer(), Some(&id("sftp")), "the active tab is");

        dock.set_focus(Some(&id("tree")));
        dock.set_view(view_without(ViewItem::SessionList));
        assert_eq!(dock.focus(), None);
    }
}
