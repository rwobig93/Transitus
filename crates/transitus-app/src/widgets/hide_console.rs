//! Starting child processes without a console window.

use std::process::Command;

/// Keeps a child from getting a console of its own. The app is a Windows GUI program, so a console
/// child it starts would otherwise open a visible console window.
///
/// Audit of the app's and the updater's Windows spawn sites: `rundll32`, `explorer` and `msiexec`
/// are GUI programs and create no console; the program the user picks in "Open with"
/// ([`FileOpener::run_with`]) may be a console program, so every launch here sets the flag.
pub trait HideConsole {
    /// Starts the child without a console window; a no-op outside Windows.
    fn hide_console(&mut self) -> &mut Self;
}

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

impl HideConsole for Command {
    fn hide_console(&mut self) -> &mut Self {
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            self.creation_flags(CREATE_NO_WINDOW);
        }
        self
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn the_console_flag_is_create_no_window() {
        assert_eq!(CREATE_NO_WINDOW, 0x0800_0000);
    }
}
