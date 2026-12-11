//! Per-tab state the host sets and reads.

use super::*;

impl Workspace {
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

    /// Sets what the tooltip of tab `id` says about its saved session (`None` clears it).
    /// Returns whether it changed.
    pub fn set_tab_session_tip(&mut self, id: TabId, tip: Option<TabSessionTip>) -> bool {
        match self.tiling.tab_mut(id) {
            Some(tab) if tab.session_tip() != tip.as_ref() => {
                tab.set_session_tip(tip);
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
}
