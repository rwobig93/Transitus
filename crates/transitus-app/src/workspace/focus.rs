//! Keyboard focus, modal state and the derived state kept valid after every change.

use super::*;

impl Workspace {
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
    pub(super) fn blocked_by_modal(message: &Message) -> bool {
        match message {
            Message::Action(_) | Message::TabMenuKey(_) => true,
            Message::Terminal(message) => message.carries_user_input(),
            _ => false,
        }
    }

    /// Scrolls the tab bar of every tile that was scrolled before it was hidden by a maximized
    /// tile back to where it was, as a bar shown again starts at its left end.
    pub(super) fn restore_tab_offsets(&self) -> Task<Message> {
        Task::batch(
            self.tab_offsets
                .iter()
                .filter(|(_, offset)| **offset > 0.0)
                .map(|(pane, offset)| TabScroll::restore(*pane, *offset)),
        )
    }

    /// Scrolls the tab bar of every tile whose active tab changed (by a click, a shortcut, a
    /// drop, a host opening or closing a tab) to show that tab.
    pub(super) fn reveal_active(&mut self) -> Task<Message> {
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
    pub(super) fn reveal_slot(&self, target: DropTarget) -> Task<Message> {
        let DropTarget::Tab { tile, index } = target else {
            return Task::none();
        };
        self.tiling
            .tile(tile)
            .and_then(|tile| tile.tabs().get(index))
            .map_or_else(Task::none, |tab| TabScroll::reveal(tile, tab.id()))
    }

    /// [`settle`](Self::settle), then save the layout: for changes made through the host API.
    pub(super) fn changed(&mut self) {
        self.settle();
        self.persist();
    }

    /// Keeps derived state valid after any change: a drag that refers to something that
    /// no longer exists ends, and terminals learn whether they have focus.
    pub(super) fn settle(&mut self) {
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
                            tracing::info!(tab = ?id, reason, "remote display keyboard released");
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

    pub(super) fn act(&mut self, action: Action) -> Task<Message> {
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
    pub(super) fn toggle_display_keyboard(&mut self) -> Task<Message> {
        let Some(tab) = self
            .tiling
            .focused_tile()
            .and_then(Tile::active_tab)
            .filter(|tab| tab.content().display().is_some())
            .map(Tab::id)
        else {
            tracing::debug!("display keyboard chord: the focused tile has no remote display");
            return Task::none();
        };
        self.toggle_keyboard_of(tab)
    }

    /// Takes the keyboard for the display of `tab` (focusing its tile) or, when it holds it,
    /// releases it: what the claim chord does.
    pub(super) fn toggle_keyboard_of(&mut self, tab: TabId) -> Task<Message> {
        let holds = self
            .tiling
            .tabs()
            .find(|candidate| candidate.id() == tab)
            .and_then(|tab| tab.content().display())
            .is_some_and(RemoteDisplay::has_keyboard);
        self.set_keyboard_of(tab, !holds)
    }

    /// Makes the display of `tab` (in any tile) hold the keyboard or not, whatever it did before:
    /// what the status bar's capture pill asks for from the state it showed. A press on the pill
    /// is outside the display, which has let go by then, so a toggle would claim it again.
    pub(super) fn set_keyboard_of(&mut self, tab: TabId, claim: bool) -> Task<Message> {
        let Some(display) = self
            .tiling
            .tabs()
            .find(|candidate| candidate.id() == tab)
            .and_then(|tab| tab.content().display())
        else {
            return Task::none();
        };
        if claim == display.has_keyboard() {
            return Task::none();
        }
        if !claim {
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
}
