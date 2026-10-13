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
//! - The bottom slot is a *drawer*: every bottom panel is a tab in the always-shown bottom strip,
//!   and at most one of them, the drawer panel, is open above it. The open drawer is the bottom
//!   slot's only docked panel. Clicking a tab opens that panel as the drawer, clicking the open
//!   tab closes it; pin and collapse flags play no part. The drawer is shown only while the
//!   bottom slot is visible.
//! - Pointing at an auto-hidden panel's edge tab opens it as a *hover* overlay without moving
//!   focus, and leaving the overlay closes it again. Focusing the panel (a click inside it, F6,
//!   a click on its tab) makes it stay open like one opened by click.
//! - Focus is either a panel or the workspace (`None`). Focusing an unpinned panel opens it as
//!   the overlay; moving focus anywhere else closes it again. Focusing a bottom panel opens it
//!   as the drawer, which stays open when focus moves away.
//! - The slot sizes, the drawer and the per-panel pin and collapse flags live in a
//!   [`PanelLayout`], the value that is persisted.

use std::collections::BTreeSet;

use super::state::PanelLayout;
use super::{PanelId, Slot};

/// Thickness of the edge strip that holds the tabs of non-docked panels.
pub const STRIP_THICKNESS: f32 = 26.0;
/// Width of a left edge strip that shows each tab's title beside its icon.
pub const LABELLED_STRIP_WIDTH: f32 = 112.0;

/// Why a registration was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DockError {
    /// A panel with this id is already registered.
    Duplicate(PanelId),
}

/// What kind of edge tab a non-docked panel gets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TabKind {
    /// A pinned panel the user collapsed, or one in a hidden slot; clicking docks it.
    Collapsed,
    /// An unpinned panel; clicking slides it in as an overlay.
    AutoHide,
    /// A bottom panel; clicking opens it as the drawer, or closes the open one.
    Drawer,
}

/// One tab in a slot's edge strip.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tab {
    pub id: PanelId,
    pub kind: TabKind,
    /// The panel is currently shown as the overlay or the open drawer.
    pub open: bool,
}

/// What to draw for one slot.
#[derive(Clone, Debug, PartialEq)]
pub struct SlotPlan {
    pub slot: Slot,
    /// Docked panels in registration order (for the bottom slot the open drawer); empty when
    /// the docked area is not shown.
    pub docked: Vec<PanelId>,
    /// Non-docked panels in registration order; for the bottom slot every panel.
    pub tabs: Vec<Tab>,
    /// Width (left) or height (bottom) of the docked area.
    pub size: f32,
    /// The overlay panel if it belongs to this slot.
    pub overlay: Option<PanelId>,
    /// The layout asks for titles beside the icons of the edge tabs.
    pub edge_labels: bool,
}

impl SlotPlan {
    /// Whether the edge tabs show their titles: always in the bottom strip, which is wide
    /// enough, and in the left one when the layout asks.
    pub fn labelled(&self) -> bool {
        self.slot == Slot::Bottom || self.edge_labels
    }

    /// Thickness of the edge strip: the icon-only thickness, or [`LABELLED_STRIP_WIDTH`] for a
    /// left strip that shows titles.
    pub fn strip_thickness(&self) -> f32 {
        match self.slot {
            Slot::Left if self.edge_labels => LABELLED_STRIP_WIDTH,
            Slot::Left | Slot::Bottom => STRIP_THICKNESS,
        }
    }

    /// The panel the whole left strip opens by hover, when the strip is a bare rail: it holds
    /// one unpinned panel and shows no titles. A pinned but collapsed panel, a strip with
    /// titles and a strip of several tabs keep their per-tab behavior.
    pub fn rail_hover_panel(&self) -> Option<&PanelId> {
        match self.tabs.as_slice() {
            [tab]
                if self.slot == Slot::Left
                    && !self.edge_labels
                    && tab.kind == TabKind::AutoHide =>
            {
                Some(&tab.id)
            }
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
}

/// An in-progress resize drag. The first pointer position becomes the origin, so the model needs
/// no window geometry.
struct Drag {
    slot: Slot,
    origin: Option<f32>,
    start_size: f32,
}

/// The dock state; see the module docs for the rules.
pub struct Dock {
    layout: PanelLayout,
    entries: Vec<Entry>,
    overlay: Option<PanelId>,
    /// The overlay was opened by pointing at its tab and nothing has focused it since.
    hover_opened: bool,
    focus: Option<PanelId>,
    drag: Option<Drag>,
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
            drag: None,
        }
    }

    /// Replaces the persisted preferences, for example after loading the saved file. Panels that
    /// are already registered pick the new flags up immediately.
    pub fn apply_layout(&mut self, layout: PanelLayout) {
        self.layout = layout.sanitized();
        self.normalize();
    }

    /// The preferences to persist.
    pub fn layout(&self) -> &PanelLayout {
        &self.layout
    }

    /// Registers `id` in `slot`. Its pinned and collapsed flags come from the persisted layout,
    /// or are pinned and expanded for a panel never seen before.
    pub fn register(&mut self, id: PanelId, slot: Slot) -> Result<(), DockError> {
        if self.entry(&id).is_some() {
            return Err(DockError::Duplicate(id));
        }
        self.entries.push(Entry { id, slot });
        Ok(())
    }

    /// Removes `id`, closing the drawer if it was the drawer panel. Its saved preferences are
    /// kept for the next time it registers.
    #[allow(
        dead_code,
        reason = "API for panels registered later (per-session panels)"
    )]
    pub fn unregister(&mut self, id: &PanelId) {
        self.entries.retain(|entry| entry.id != *id);
        if self.layout.drawer.as_ref() == Some(id) {
            self.layout.drawer = None;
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

    #[allow(dead_code, reason = "API for panels registered later")]
    pub fn is_slot_visible(&self, slot: Slot) -> bool {
        self.layout.slot(slot).visible
    }

    /// Whether `id` occupies its slot's persistent area: a docked left panel, or the open
    /// drawer.
    pub fn is_docked(&self, id: &PanelId) -> bool {
        self.entry(id).is_some_and(|entry| match entry.slot {
            Slot::Bottom => self.drawer() == Some(id),
            Slot::Left => {
                let pref = self.layout.panel(id);
                pref.pinned && !pref.collapsed && self.layout.slot(entry.slot).visible
            }
        })
    }

    /// The bottom panel open as the drawer, while the bottom slot is visible.
    pub fn drawer(&self) -> Option<&PanelId> {
        self.layout.drawer.as_ref().filter(|id| {
            self.slot_of(id) == Some(Slot::Bottom) && self.layout.slot(Slot::Bottom).visible
        })
    }

    /// Opens the bottom panel `id` as the drawer, closing any other, and shows the bottom slot.
    /// Focus stays where it is unless it was on the drawer this replaces.
    pub fn open_drawer(&mut self, id: &PanelId) {
        if self.slot_of(id) != Some(Slot::Bottom) {
            return;
        }
        self.layout.drawer = Some(id.clone());
        self.layout.slot_mut(Slot::Bottom).visible = true;
        self.normalize();
    }

    /// Closes the drawer; focus on it returns to the workspace.
    pub fn close_drawer(&mut self) {
        self.layout.drawer = None;
        self.normalize();
    }

    /// Whether `id` is an unpinned left panel, which slides in as the overlay.
    fn auto_hides(&self, id: &PanelId) -> bool {
        self.slot_of(id) == Some(Slot::Left) && !self.is_pinned(id)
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
        let mut docked = Vec::new();
        let mut tabs = Vec::new();
        for entry in self.entries.iter().filter(|entry| entry.slot == slot) {
            let docked_here = self.is_docked(&entry.id);
            if docked_here {
                docked.push(entry.id.clone());
            }
            if slot == Slot::Bottom {
                tabs.push(Tab {
                    id: entry.id.clone(),
                    kind: TabKind::Drawer,
                    open: docked_here,
                });
            } else if !docked_here {
                tabs.push(Tab {
                    id: entry.id.clone(),
                    kind: if self.is_pinned(&entry.id) {
                        TabKind::Collapsed
                    } else {
                        TabKind::AutoHide
                    },
                    open: self.overlay.as_ref() == Some(&entry.id),
                });
            }
        }
        let overlay = self
            .overlay
            .clone()
            .filter(|id| self.slot_of(id) == Some(slot));
        SlotPlan {
            slot,
            docked,
            tabs,
            size: self.layout.slot(slot).size,
            overlay,
            edge_labels: self.layout.edge_labels,
        }
    }

    /// Turns the titles beside the icons of the left edge tabs on or off.
    pub fn set_edge_labels(&mut self, on: bool) {
        self.layout.edge_labels = on;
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

    /// Shows or hides a slot's docked area; its edge strip stays. A hidden bottom slot keeps
    /// which panel is the drawer and shows it again when the slot is shown.
    pub fn toggle_slot(&mut self, slot: Slot) {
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
    /// auto-hidden one opens as the overlay, or closes if it already is. A bottom tab opens its
    /// panel as the drawer and focuses it, or closes the drawer when it is the open one.
    pub fn tab_clicked(&mut self, id: &PanelId) {
        if !self.is_registered(id) {
            return;
        }
        if self.drawer() == Some(id) {
            self.close_drawer();
        } else if self.auto_hides(id) && self.overlay.as_ref() == Some(id) {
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

    /// The pointer reached the edge tab of `id`: an unpinned panel opens as the overlay without
    /// taking focus. Does nothing for any other panel or while another panel's overlay is open.
    pub fn hover_open(&mut self, id: &PanelId) {
        if self.auto_hides(id) && self.overlay.is_none() {
            self.overlay = Some(id.clone());
            self.hover_opened = true;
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

    /// Moves focus to `target` (a panel) or to the workspace (`None`). Focusing an unpinned
    /// panel opens it as the overlay; any other overlay closes. A pinned panel that is not
    /// docked is expanded first, and a bottom panel is opened as the drawer.
    pub fn set_focus(&mut self, target: Option<&PanelId>) {
        let target = target.filter(|id| self.is_registered(id));
        self.overlay = None;
        self.hover_opened = false;
        if let Some(id) = target
            && !self.is_docked(id)
        {
            match self.slot_of(id) {
                Some(Slot::Bottom) => self.open_drawer(id),
                Some(slot) if self.is_pinned(id) => self.reveal(id, slot),
                _ => self.overlay = Some(id.clone()),
            }
        }
        self.focus = target.cloned();
        self.normalize();
    }

    /// Cycles focus through the docked panels (the open drawer among them) and the auto-hidden
    /// ones, in registration order, and then the workspace.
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

    /// Closes the overlay, returning focus to the workspace if the overlay held it. Focus on
    /// the drawer returns to the workspace too, with the drawer left open.
    pub fn dismiss_overlay(&mut self) {
        self.overlay = None;
        self.hover_opened = false;
        if self.focus.is_some() && self.focus.as_ref() == self.drawer() {
            self.focus = None;
        }
        self.normalize();
    }

    /// Starts a resize drag of `slot`'s docked area.
    pub fn begin_resize(&mut self, slot: Slot) {
        self.drag = Some(Drag {
            slot,
            origin: None,
            start_size: self.layout.slot(slot).size,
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
        self.layout.slot_mut(slot).size = size;
    }

    /// Grows (positive `delta`) or shrinks `slot`'s docked area by `delta` logical pixels, the
    /// keyboard's counterpart of a drag, clamped to the slot's bounds. Does nothing while a
    /// drag is in progress or when no panel is docked in the slot. Returns whether the size
    /// changed.
    pub fn resize_by(&mut self, slot: Slot, delta: f32) -> bool {
        if self.drag.is_some() || !delta.is_finite() || self.plan(slot).docked.is_empty() {
            return false;
        }
        let current = self.layout.slot(slot).size;
        let size = (current + delta).clamp(slot.min_size(), slot.max_size());
        self.layout.slot_mut(slot).size = size;
        size != current
    }

    /// Ends the drag; returns whether one was in progress.
    pub fn end_resize(&mut self) -> bool {
        self.drag.take().is_some()
    }

    fn entry(&self, id: &PanelId) -> Option<&Entry> {
        self.entries.iter().find(|entry| entry.id == *id)
    }

    /// Expands `id` and shows its slot so a newly pinned or clicked panel actually appears.
    fn reveal(&mut self, id: &PanelId, slot: Slot) {
        self.layout.panel_mut(id).collapsed = false;
        self.layout.slot_mut(slot).visible = true;
    }

    /// Restores the invariants after any change: the overlay is a registered, non-docked panel
    /// and focus is on something the user can see.
    fn normalize(&mut self) {
        if let Some(id) = self.overlay.clone()
            && (!self.is_registered(&id) || self.is_docked(&id))
        {
            self.overlay = None;
        }
        self.hover_opened &= self.overlay.is_some();
        if let Some(id) = self.focus.clone()
            && !(self.is_docked(&id) || self.overlay.as_ref() == Some(&id))
        {
            self.focus = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(name: &str) -> PanelId {
        PanelId::new(name)
    }

    fn dock_with(panels: &[(&str, Slot)]) -> Dock {
        let mut dock = Dock::default();
        for (name, slot) in panels {
            dock.register(id(name), *slot).expect("register");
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
                open: false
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
            dock.register(id("tree"), Slot::Bottom),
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
        assert_eq!(overlaid.extent(), STRIP_THICKNESS);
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
        assert_eq!(dock.layout().bottom.size, bottom + 30.0);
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
        dock.register(id("late"), Slot::Left).expect("register");

        assert!(!dock.is_pinned(&id("tree")));
        assert!(dock.is_collapsed(&id("late")));
        assert_eq!(dock.plan(Slot::Left).size, 333.0);
    }

    #[test]
    fn the_layout_snapshot_round_trips_through_a_fresh_dock() {
        let mut dock = dock_with(&[("tree", Slot::Left), ("cmd", Slot::Bottom)]);
        dock.set_pinned(&id("tree"), false);
        dock.toggle_collapsed(&id("cmd"));
        dock.toggle_slot(Slot::Bottom);
        dock.begin_resize(Slot::Left);
        dock.resize_to(10.0);
        dock.resize_to(50.0);
        dock.end_resize();

        let mut restored = Dock::new(dock.layout().clone());
        restored.register(id("tree"), Slot::Left).expect("register");
        restored
            .register(id("cmd"), Slot::Bottom)
            .expect("register");

        assert_eq!(restored.plan(Slot::Left), dock.plan(Slot::Left));
        assert_eq!(restored.plan(Slot::Bottom), dock.plan(Slot::Bottom));
        assert!(!restored.is_slot_visible(Slot::Bottom));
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

    fn drawer_dock() -> Dock {
        dock_with(&[
            ("tree", Slot::Left),
            ("cmd", Slot::Bottom),
            ("bars", Slot::Bottom),
            ("scripts", Slot::Bottom),
        ])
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
        assert_eq!(open.docked, vec![id("bars")]);
        assert_eq!(drawer_tabs(&dock), tabs(Some("bars")));
        assert_eq!(open.extent(), STRIP_THICKNESS + open.size);
        assert_eq!(
            dock.focus(),
            Some(&id("bars")),
            "an opened panel takes focus"
        );
        assert_eq!(dock.overlay(), None, "a drawer is never the overlay");

        dock.tab_clicked(&id("scripts"));
        assert_eq!(dock.plan(Slot::Bottom).docked, vec![id("scripts")]);
        assert_eq!(drawer_tabs(&dock), tabs(Some("scripts")));
        assert_eq!(dock.focus(), Some(&id("scripts")));

        dock.tab_clicked(&id("scripts"));
        assert_eq!(dock.drawer(), None);
        assert_eq!(drawer_tabs(&dock), tabs(None));
        assert_eq!(dock.focus(), None, "closing the drawer returns focus");
        assert_eq!(dock.plan(Slot::Bottom).extent(), STRIP_THICKNESS);
    }

    #[test]
    fn opening_the_drawer_from_code_keeps_focus_and_close_drawer_closes_it() {
        let mut dock = drawer_dock();
        dock.set_focus(Some(&id("tree")));

        dock.open_drawer(&id("cmd"));
        assert_eq!(dock.drawer(), Some(&id("cmd")));
        assert_eq!(dock.focus(), Some(&id("tree")));
        dock.open_drawer(&id("tree"));
        assert_eq!(dock.drawer(), Some(&id("cmd")), "a left panel is no drawer");

        dock.close_drawer();
        assert_eq!(dock.drawer(), None);
        assert!(dock.is_docked(&id("tree")), "the left slot is untouched");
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
        assert_eq!(dock.layout().drawer, None);
        assert_eq!(dock.focus(), None);
        dock.register(id("cmd"), Slot::Bottom).expect("register");
        assert_eq!(dock.drawer(), None, "a returning panel does not reopen");
    }

    #[test]
    fn a_hidden_bottom_slot_hides_the_drawer_until_shown_or_a_tab_is_clicked() {
        let mut dock = drawer_dock();
        dock.tab_clicked(&id("cmd"));

        dock.toggle_slot(Slot::Bottom);
        let hidden = dock.plan(Slot::Bottom);
        assert!(hidden.docked.is_empty());
        assert_eq!(drawer_tabs(&dock), tabs(None), "the strip stays");
        assert_eq!(hidden.extent(), STRIP_THICKNESS);
        assert_eq!(dock.focus(), None);
        assert!(!dock.visible_panels().contains(&id("cmd")));

        dock.toggle_slot(Slot::Bottom);
        assert_eq!(dock.drawer(), Some(&id("cmd")), "shown again as it was");

        dock.toggle_slot(Slot::Bottom);
        dock.tab_clicked(&id("cmd"));
        assert!(dock.is_slot_visible(Slot::Bottom));
        assert_eq!(dock.drawer(), Some(&id("cmd")), "the click reopens it");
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
        assert_eq!(dock.layout().bottom.size, start + 24.0);
        dock.begin_resize(Slot::Bottom);
        dock.resize_to(0.0);
        dock.resize_to(-1.0e6);
        dock.end_resize();
        assert_eq!(dock.layout().bottom.size, Slot::Bottom.max_size());

        let mut restored = Dock::new(dock.layout().clone());
        for (name, slot) in [("cmd", Slot::Bottom), ("bars", Slot::Bottom)] {
            restored.register(id(name), slot).expect("register");
        }
        assert_eq!(restored.drawer(), Some(&id("cmd")));
        assert_eq!(restored.plan(Slot::Bottom).size, Slot::Bottom.max_size());
    }

    #[test]
    fn f6_reaches_the_tree_then_the_open_drawer_and_focus_or_escape_leave_it_open() {
        let mut dock = drawer_dock();
        dock.cycle_focus(false);
        assert_eq!(dock.focus(), Some(&id("tree")));
        dock.cycle_focus(false);
        assert_eq!(dock.focus(), None, "a closed drawer is skipped");

        // Focusing a closed bottom panel, as a chord does, opens it.
        dock.set_focus(Some(&id("scripts")));
        assert_eq!(dock.drawer(), Some(&id("scripts")));
        dock.set_focus(None);
        assert_eq!(
            dock.drawer(),
            Some(&id("scripts")),
            "the workspace leaves it open"
        );

        let mut seen = Vec::new();
        for _ in 0..3 {
            dock.cycle_focus(false);
            seen.push(dock.focus().cloned());
        }
        assert_eq!(seen, vec![Some(id("tree")), Some(id("scripts")), None]);
        dock.cycle_focus(true);
        assert_eq!(dock.focus(), Some(&id("scripts")));

        // Escape from the drawer goes back to the workspace and keeps the drawer.
        dock.dismiss_overlay();
        assert_eq!(dock.focus(), None);
        assert_eq!(dock.drawer(), Some(&id("scripts")));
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
        };
        let mut dock = Dock::new(saved);
        dock.register(id("cmd"), Slot::Bottom).expect("register");
        assert_eq!(drawer_tabs(&dock), [("cmd".to_owned(), false)]);

        dock.tab_clicked(&id("cmd"));
        assert!(dock.is_docked(&id("cmd")));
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
    fn only_a_lone_unpinned_left_panel_without_titles_makes_the_strip_a_hover_rail() {
        let mut dock = dock_with(&[("tree", Slot::Left), ("log", Slot::Bottom)]);
        assert_eq!(dock.plan(Slot::Left).rail_hover_panel(), None, "docked");

        dock.toggle_collapsed(&id("tree"));
        assert_eq!(dock.plan(Slot::Left).rail_hover_panel(), None, "collapsed");

        dock.toggle_collapsed(&id("tree"));
        dock.set_pinned(&id("tree"), false);
        assert_eq!(dock.plan(Slot::Left).rail_hover_panel(), Some(&id("tree")));
        assert_eq!(dock.plan(Slot::Bottom).rail_hover_panel(), None, "bottom");

        dock.set_edge_labels(true);
        assert_eq!(dock.plan(Slot::Left).rail_hover_panel(), None, "titles");
    }

    #[test]
    fn a_left_strip_of_several_tabs_is_not_a_hover_rail() {
        let dock = auto_hide_dock();

        assert_eq!(dock.plan(Slot::Left).tabs.len(), 2);
        assert_eq!(dock.plan(Slot::Left).rail_hover_panel(), None);
    }

    #[test]
    fn hovering_a_pinned_collapsed_bottom_or_unknown_tab_opens_nothing() {
        let mut dock = dock_with(&[("tree", Slot::Left), ("log", Slot::Bottom)]);
        dock.hover_open(&id("tree"));
        assert_eq!(dock.overlay(), None, "pinned and docked");

        dock.toggle_collapsed(&id("tree"));
        dock.hover_open(&id("tree"));
        assert_eq!(dock.overlay(), None, "pinned and collapsed");

        dock.hover_open(&id("log"));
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
}
