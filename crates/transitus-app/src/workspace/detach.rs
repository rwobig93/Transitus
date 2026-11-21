//! Tab drags, drops, the tab menu and moving tabs between windows.

use super::*;

impl Workspace {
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

    pub(super) fn finish_drag(&mut self) {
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

    /// A press on tab `id` of tile `pane`: focuses and activates it and starts a drag.
    pub(super) fn press_tab(&mut self, pane: Pane, id: TabId) {
        self.prompt = None;
        self.tiling.set_focus(pane);
        if let Some(tile) = self.tiling.tile_mut(pane) {
            tile.activate(id);
        }
        self.drag = Some(TabDrag::new(id));
    }

    /// Runs `update` on the drag in progress, if any.
    pub(super) fn with_drag(&mut self, update: impl FnOnce(&mut TabDrag)) {
        if let Some(drag) = &mut self.drag {
            update(drag);
        }
    }

    /// A dragged tab moved over `target`; entering a new tab slot scrolls it into view.
    pub(super) fn drag_over(&mut self, target: DropTarget) -> Task<Message> {
        let entered = self.drag.as_mut().is_some_and(|drag| {
            let before = drag.hover();
            drag.hover_over(target);
            drag.hover() != before
        });
        if entered {
            self.reveal_slot(target)
        } else {
            Task::none()
        }
    }

    pub(super) fn cancel_drag(&mut self) {
        self.drag = None;
        self.outgoing_drop = None;
    }

    /// A choice in a tab's menu: closes are the workspace's own, the rest go to the host.
    pub(super) fn tab_action(&mut self, tab: TabId, action: TabAction) {
        match action {
            TabAction::Close => self.close_asking(CloseRequest::Tab(tab)),
            TabAction::CloseRight | TabAction::CloseLeft | TabAction::CloseOthers => {
                let ids = action.bulk_close(&self.tile_order(tab), tab);
                self.close_asking(CloseRequest::Tabs(ids));
            }
            _ => self.events.push(Event::TabAction { tab, action }),
        }
    }
}
