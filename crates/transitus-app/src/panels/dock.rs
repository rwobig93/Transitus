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
//!   overlay closes (a click-opened one too when asked) and the open tab is drawn plain
//!   ([`SlotPlan::quiet`]) until a tab or an overlay panel is used again. The active tab stays lit.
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
    /// A blur held back the open look of the tabs (see [`Dock::blur`]).
    pub quiet: bool,
}

impl SlotPlan {
    /// `tab` as it is drawn: open only while the plan is not [quiet](Self::quiet); the active
    /// tab stays active.
    pub fn drawn(&self, tab: &Tab) -> Tab {
        Tab {
            open: tab.open && !self.quiet,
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
        // The saved tab is selected only when it is a shown bottom panel; the drawer stays
        // closed, and a layout without a usable tab leaves the current one alone.
        if let Some(id) = self.layout.active_drawer.clone()
            && self.slot_of(&id) == Some(Slot::Bottom)
            && self.slot_shown(Slot::Bottom)
        {
            self.last_drawer = Some(id);
        }
        self.normalize();
    }

    /// Selects `id` as the drawer tab and records it in the layout to persist. The layout keeps
    /// its saved tab when the selection is cleared, as it does for an unregistered panel.
    fn select_drawer_tab(&mut self, id: PanelId) {
        self.layout.active_drawer = Some(id.clone());
        self.last_drawer = Some(id);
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

    #[cfg(test)]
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
            self.select_drawer_tab(id.clone());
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

    /// Moves focus to the workspace and leaves the overlay open, whoever opened it.
    pub fn release_focus(&mut self) {
        self.focus = None;
        self.normalize();
    }

    /// Dismisses visual focus. Focus returns to the workspace unless `keep_focus`, and the
    /// overlay closes as `close` says. The open tab is drawn plain until a tab or an overlay
    /// panel is used again, so a drawer that stays open no longer stands out; the active tab
    /// keeps its look.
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
        if let Some(id) = self.drawer().cloned() {
            self.select_drawer_tab(id);
        }
        if let Some(id) = self.focus.clone()
            && !self.is_visible(&id)
        {
            self.focus = None;
        }
    }
}

#[cfg(test)]
mod tests;
