use transitus_core::model::{SCROLLBACK_MAX_LINES, TerminalGroupSettings, TerminalSettings};

/// The cursor blink and scrollback size a source stored for a session. A value is kept only
/// when it differs from the built-in baseline; an equal or absent one is left to inherit.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct TerminalLook {
    pub(crate) cursor_blink: Option<bool>,
    pub(crate) scrollback_lines: Option<u32>,
}

impl TerminalLook {
    /// Sets the units on `terminal`; scrollback is clamped to the most history a terminal keeps.
    pub(crate) fn apply(self, terminal: &mut TerminalSettings) {
        let baseline = TerminalGroupSettings::builtin();
        terminal.cursor_blink = self
            .cursor_blink
            .filter(|blink| *blink != baseline.cursor_blink);
        terminal.scrollback_lines = self
            .scrollback_lines
            .map(|lines| lines.min(SCROLLBACK_MAX_LINES))
            .filter(|lines| *lines != baseline.scrollback_lines);
    }
}
