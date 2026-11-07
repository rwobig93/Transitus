//! An event formatter that keeps every log event on one line.

use std::fmt;

use tracing::{Event, Subscriber};
use tracing_subscriber::fmt::format::{Format, Full, Writer};
use tracing_subscriber::fmt::time::SystemTime;
use tracing_subscriber::fmt::{FmtContext, FormatEvent, FormatFields};
use tracing_subscriber::registry::LookupSpan;

/// Wraps the default event format and folds line breaks in the rendered event, so a message
/// built with a pretty `{:#?}` (from any crate, at any level) stays a single log line.
pub struct SingleLine {
    inner: Format<Full, SystemTime>,
}

impl SingleLine {
    pub fn new() -> Self {
        Self {
            inner: Format::default().with_ansi(false),
        }
    }

    /// Replaces each line break and the indentation after it with one space and ends the
    /// text with exactly one newline.
    pub fn fold(rendered: &str) -> String {
        let mut folded = String::with_capacity(rendered.len() + 1);
        let mut chars = rendered.trim_end_matches(['\r', '\n']).chars().peekable();
        while let Some(c) = chars.next() {
            if c == '\n' || c == '\r' {
                while chars.next_if(|next| next.is_whitespace()).is_some() {}
                if !folded.ends_with(' ') {
                    folded.push(' ');
                }
            } else {
                folded.push(c);
            }
        }
        folded.push('\n');
        folded
    }
}

impl Default for SingleLine {
    fn default() -> Self {
        Self::new()
    }
}

impl<S, N> FormatEvent<S, N> for SingleLine
where
    S: Subscriber + for<'a> LookupSpan<'a>,
    N: for<'a> FormatFields<'a> + 'static,
{
    fn format_event(
        &self,
        ctx: &FmtContext<'_, S, N>,
        mut writer: Writer<'_>,
        event: &Event<'_>,
    ) -> fmt::Result {
        let mut rendered = String::new();
        self.inner
            .format_event(ctx, Writer::new(&mut rendered), event)?;
        writer.write_str(&Self::fold(&rendered))
    }
}

#[cfg(test)]
mod tests {
    use super::SingleLine;

    #[test]
    fn fold_joins_indented_lines_and_ends_with_one_newline() {
        assert_eq!(
            SingleLine::fold("INFO x: Foo {\n    a: 1,\n    b: 2,\n}\n\n"),
            "INFO x: Foo { a: 1, b: 2, }\n"
        );
    }

    #[test]
    fn fold_handles_crlf_and_blank_lines() {
        assert_eq!(SingleLine::fold("a\r\n\r\n  b\n"), "a b\n");
    }
}
