//! The question before the user closes tabs a script's run holds (closing cancels the run) or
//! several live sessions at once (closing disconnects them), so nothing closes until it is
//! answered.
//!
//! The workspace holds such a close back ([`Event::CloseConfirmRequested`]) and the app keeps it
//! as a [`PendingClose`], drawn as a popup over the window that raised it. Cancel is the safe
//! default; confirming closes what was asked and the closed held tabs cancel their runs.

use super::popup::Popup;
use crate::strings;
use crate::workspace::{CloseRequest, TabId};

/// The popup kind (widget state resets when it changes).
pub const SCOPE: &str = "close-confirm";

/// How the question was answered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer {
    Confirmed,
    Declined,
}

/// A close that waits for the user's answer.
#[derive(Clone, Debug, PartialEq)]
pub struct PendingClose {
    window: iced::window::Id,
    request: CloseRequest,
    held: Vec<(TabId, String)>,
    live: usize,
}

impl PendingClose {
    pub fn new(
        window: iced::window::Id,
        request: CloseRequest,
        held: Vec<(TabId, String)>,
        live: usize,
    ) -> Self {
        Self {
            window,
            request,
            held,
            live,
        }
    }

    /// The window whose tabs the close is about; it draws the question.
    pub fn window(&self) -> iced::window::Id {
        self.window
    }

    pub fn request(&self) -> &CloseRequest {
        &self.request
    }

    pub fn into_request(self) -> CloseRequest {
        self.request
    }

    /// Takes over what the close would end now, which the question's text follows; `false`
    /// when that leaves nothing to ask.
    pub fn refresh(&mut self, (held, live): (Vec<(TabId, String)>, usize)) -> bool {
        self.held = held;
        self.live = live;
        !self.held.is_empty() || self.live > 0
    }

    pub fn popup(&self) -> Popup<'_, Answer> {
        let (title, text, accept) = if self.held.is_empty() {
            (
                strings::CLOSE_LIVE_TITLE,
                strings::close_live_confirm(self.live),
                strings::CLOSE_LIVE_ACCEPT,
            )
        } else {
            let scripts: Vec<String> = self.held.iter().map(|(_, script)| script.clone()).collect();
            let mut text = strings::close_held_confirm(&scripts);
            if self.live > 0 {
                text = format!("{text} {}", strings::close_live_confirm(self.live));
            }
            (strings::CLOSE_HELD_TITLE, text, strings::CLOSE_HELD_ACCEPT)
        };
        Popup::confirm(
            SCOPE,
            title,
            text,
            accept,
            Answer::Confirmed,
            Answer::Declined,
        )
    }
}
