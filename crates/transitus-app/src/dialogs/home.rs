//! Which window draws a dialog that is not tied to one window's content.
//!
//! A prompt asked by a connection, and the vault unlock, are drawn in exactly one window: the
//! one holding the tab that asked, or for a dialog without a tab the window the user used last.
//! Dialogs of the main window (the folder picker, popups of the panels, the update dialog, the
//! vault creation, the mode-switch question) always stay in the main window.
//! The one-time connect dialog is drawn in the window of the tab whose menu opened it, or in the
//! window used last when the session list opened it.

use crate::workspace::TabId;

/// Who a dialog is for; `WindowModes::window_for` turns it into a window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DialogOwner {
    /// The window holding this tab (the main window when the tab is gone).
    Tab(TabId),
    /// Nobody in particular (a notice, a changed host key, the vault unlock, a user name asked
    /// before its tab exists): the main or workspace window focused most recently.
    Recent,
}
