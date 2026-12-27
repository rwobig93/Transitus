//! Opening and closing tabs and tiles.

use super::*;

impl Workspace {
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
        self.open_tab(Tab::new(&self.tracker, title, session, content))
    }

    /// [`Self::open_content`] for a one-time connect: the tab is never saved with the layout.
    pub fn open_transient_content(
        &mut self,
        title: impl Into<String>,
        session: Option<String>,
        content: Content,
    ) -> TabId {
        let mut tab = Tab::new(&self.tracker, title, session, content);
        tab.set_transient();
        self.open_tab(tab)
    }

    fn open_tab(&mut self, tab: Tab) -> TabId {
        let pane = self.tiling.focus();
        let id = self.add_tab(pane, tab);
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
            CloseRequest::Restore => self.restore(),
        }
    }

    /// Whether closing several live sessions at once asks first.
    pub fn set_confirm_live_close(&mut self, confirm: bool) {
        self.confirm_live_close = confirm;
    }

    /// A close the user asked for: done at once, unless it takes tabs a script's run holds or
    /// two or more live sessions, in which case nothing closes and
    /// [`Event::CloseConfirmRequested`] asks the host.
    pub(super) fn close_asking(&mut self, request: CloseRequest) {
        let (held, live) = self.close_stakes(&request);
        if held.is_empty() && live == 0 {
            self.perform_close(request);
        } else {
            self.events.push(Event::CloseConfirmRequested {
                request,
                held,
                live,
            });
        }
    }

    /// What `request` would end that is worth a question: the held tabs with their scripts,
    /// and the live sessions.
    pub fn close_stakes(&self, request: &CloseRequest) -> (Vec<(TabId, String)>, usize) {
        let held = self
            .tabs_of(request)
            .into_iter()
            .filter_map(|tab| Some((tab.id(), tab.hold()?.script.clone())))
            .collect();
        (held, self.live_to_ask_about(request))
    }

    /// The live sessions `request` would disconnect, when there are enough of them to ask
    /// about and that question is on; else none.
    fn live_to_ask_about(&self, request: &CloseRequest) -> usize {
        if !self.confirm_live_close {
            return 0;
        }
        let live = self
            .tabs_of(request)
            .into_iter()
            .filter(|tab| matches!(tab.connection(), ConnState::Connecting | ConnState::Live))
            .count();
        if live >= 2 { live } else { 0 }
    }

    /// The open tabs `request` would close.
    fn tabs_of(&self, request: &CloseRequest) -> Vec<&Tab> {
        match request {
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
            CloseRequest::All | CloseRequest::Restore => self.tiling.tabs().collect(),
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

    pub(super) fn add_tab(&mut self, pane: Pane, tab: Tab) -> TabId {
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

    #[cfg(any(test, debug_assertions))]
    pub(super) fn open_new_terminal(&mut self, pane: Pane) -> TabId {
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
    pub(super) fn retire(&mut self, tab: Tab) {
        self.events.push(Event::TabClosed {
            tab: tab.id(),
            session: tab.session().map(str::to_owned),
        });
        drop(tab);
    }

    pub(super) fn split(&mut self, pane: Pane, axis: Axis) {
        self.tiling.split(pane, axis);
    }
}
