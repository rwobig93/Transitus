//! The question before the user closes tabs a script's run holds: closing cancels the run, so
//! nothing closes until it is answered.
//!
//! The workspace holds such a close back ([`Event::CloseHeldRequested`]) and the app keeps it as
//! a [`PendingClose`], drawn as a popup over the window that raised it. Cancel is the safe
//! default; confirming closes what was asked and the closed tabs cancel their runs.

use super::popup::Popup;
use crate::strings;
use crate::workspace::{CloseRequest, TabId};

/// The popup kind (widget state resets when it changes).
pub const SCOPE: &str = "close-held";

/// How the question was answered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer {
    Confirmed,
    Declined,
}

/// A close of held tabs that waits for the user's answer.
#[derive(Clone, Debug, PartialEq)]
pub struct PendingClose {
    window: iced::window::Id,
    request: CloseRequest,
    held: Vec<(TabId, String)>,
}

impl PendingClose {
    pub fn new(
        window: iced::window::Id,
        request: CloseRequest,
        held: Vec<(TabId, String)>,
    ) -> Self {
        Self {
            window,
            request,
            held,
        }
    }

    /// The window whose tabs the close is about; it draws the question.
    pub fn window(&self) -> iced::window::Id {
        self.window
    }

    pub fn into_request(self) -> CloseRequest {
        self.request
    }

    /// Whether any of the tabs the question names is still held.
    pub fn any_held(&self, is_held: impl Fn(TabId) -> bool) -> bool {
        self.held.iter().any(|(tab, _)| is_held(*tab))
    }

    pub fn popup(&self) -> Popup<'_, Answer> {
        let scripts: Vec<String> = self.held.iter().map(|(_, script)| script.clone()).collect();
        Popup::confirm(
            SCOPE,
            strings::CLOSE_HELD_TITLE,
            strings::close_held_confirm(&scripts),
            strings::CLOSE_HELD_ACCEPT,
            Answer::Confirmed,
            Answer::Declined,
        )
    }
}
