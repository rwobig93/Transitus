//! Routing widget and chrome messages to the tab that owns them.

use super::*;

impl Workspace {
    /// Hands a display widget message to its display. A click into a display focuses its
    /// tile first (the widget captures the click, so the tile would not see it). The task is
    /// the tab chrome's reaction to the display taking the keyboard.
    pub(super) fn route_display(&mut self, message: remote_display::Message) -> Task<Message> {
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
    pub(super) fn route_files(&mut self, message: TabMessage) -> Task<Message> {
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
    pub(super) fn route_chrome(&mut self, message: &ChromeMessage) -> Task<Message> {
        let id = message.display();
        self.tiling
            .tabs_mut()
            .find(|tab| tab.content().display().is_some_and(|d| d.id() == id))
            .and_then(Tab::chrome_mut)
            .map_or_else(Task::none, |chrome| chrome.update(message))
    }

    pub(super) fn route_terminal(&mut self, message: terminal::Message) {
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
}
