//! The connect prompt shown inside a tile.

use super::*;

impl Workspace {
    /// Shows the connect prompt in tile `pane`, which takes focus, and focuses its input. A
    /// prompt already open there keeps what was typed.
    pub(super) fn open_prompt<T: Send + 'static>(&mut self, pane: Pane) -> Task<T> {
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
    pub(super) fn route_prompt(&mut self, message: connect_bar::Message) {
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
}
