//! Selectable monospace text the user cannot edit, with the state of a Copy button that reads
//! `Copied` for a moment.

use std::time::Duration;

use iced::widget::{text, text_editor};
use iced::{Element, Font, Length, Task};

use crate::style;

/// How long a Copy button reads `Copied`.
const COPIED_FOR: Duration = Duration::from_secs(2);

/// The state of a Copy button that reads `Copied` for a moment after a copy.
#[derive(Default)]
pub struct CopyMark {
    /// Copies so far; the latest one's mark is the one showing.
    copies: u32,
    copied: bool,
}

impl CopyMark {
    /// Whether the button should read `Copied`.
    pub fn showing(&self) -> bool {
        self.copied
    }

    /// Starts the mark. The returned task makes `ended` carry the copy's number back to
    /// [`Self::end`] once the mark is over.
    pub fn start<M: Send + 'static>(
        &mut self,
        ended: impl Fn(u32) -> M + Send + 'static,
    ) -> Task<M> {
        self.copies += 1;
        self.copied = true;
        let copy = self.copies;
        // The timer starts inside the task: `update` runs outside a runtime.
        Task::perform(async { tokio::time::sleep(COPIED_FOR).await }, move |()| {
            ended(copy)
        })
    }

    /// The mark of copy number `copy` is over; a mark of an older copy is ignored.
    pub fn end(&mut self, copy: u32) {
        self.copied &= copy != self.copies;
    }
}

/// A read-only text editor over `text`, and whether the last Copy of it is still showing.
#[derive(Default)]
pub struct ReadonlyText {
    text: String,
    content: text_editor::Content,
    mark: CopyMark,
}

impl ReadonlyText {
    /// Shows `text`. Equal text changes nothing, so a selection and the scroll position stay.
    pub fn set_text(&mut self, text: String) {
        if self.text != text {
            self.content = text_editor::Content::with_text(&text);
            self.text = text;
        }
    }

    /// The text on show, which is exactly what [`Self::copy`] puts on the clipboard.
    pub fn text(&self) -> &str {
        &self.text
    }

    /// The selected text, for tests.
    #[cfg(test)]
    pub(crate) fn selection(&self) -> Option<String> {
        self.content.selection()
    }

    /// Applies a cursor or selection action; an edit is dropped.
    pub fn perform(&mut self, action: text_editor::Action) {
        if !action.is_edit() {
            self.content.perform(action);
        }
    }

    /// Whether the Copy button should read `Copied`.
    pub fn copied(&self) -> bool {
        self.mark.showing()
    }

    /// Puts the text on the clipboard and starts the `Copied` mark; `ended` makes the message
    /// that carries the copy's number back to [`Self::copy_ended`] once the mark is over.
    pub fn copy<M: Send + 'static>(
        &mut self,
        ended: impl Fn(u32) -> M + Send + 'static,
    ) -> Task<M> {
        Task::batch([
            iced::clipboard::write(self.text.clone()),
            self.mark.start(ended),
        ])
    }

    /// The `Copied` mark of copy number `copy` is over; a mark of an older copy is ignored.
    pub fn copy_ended(&mut self, copy: u32) {
        self.mark.end(copy);
    }

    /// The editor, filling its height; `on_action` makes the message of an editor action,
    /// which comes back to [`Self::perform`].
    pub fn view<'a, M: Clone + 'a>(
        &'a self,
        on_action: impl Fn(text_editor::Action) -> M + 'a,
    ) -> Element<'a, M> {
        self.view_with(on_action, Length::Fill, Font::MONOSPACE)
    }

    /// The editor at `height` in `font`.
    pub fn view_with<'a, M: Clone + 'a>(
        &'a self,
        on_action: impl Fn(text_editor::Action) -> M + 'a,
        height: Length,
        font: Font,
    ) -> Element<'a, M> {
        text_editor(&self.content)
            .on_action(on_action)
            .style(style::text_editor)
            .font(font)
            .size(style::TEXT_BASE)
            .padding(style::SPACE_SM)
            .wrapping(text::Wrapping::WordOrGlyph)
            .height(height)
            .into()
    }
}

#[cfg(test)]
mod tests {
    use std::task::{Context, Poll, Waker};

    use iced::futures::StreamExt;
    use iced::widget::text_editor::{Action, Edit, Motion};

    use super::*;

    fn clipboard_writes(task: Task<u32>) -> Vec<String> {
        let Some(mut stream) = iced_runtime::task::into_stream(task) else {
            return Vec::new();
        };
        let mut context = Context::from_waker(Waker::noop());
        let mut found = Vec::new();
        loop {
            let next = std::pin::pin!(stream.next());
            match std::future::Future::poll(next, &mut context) {
                Poll::Ready(Some(iced_runtime::Action::Clipboard(
                    iced_runtime::clipboard::Action::Write { contents, .. },
                ))) => found.push(contents),
                Poll::Ready(Some(_)) => {}
                Poll::Ready(None) | Poll::Pending => return found,
            }
        }
    }

    fn shown(text: &str) -> ReadonlyText {
        let mut shown = ReadonlyText::default();
        shown.set_text(text.to_owned());
        shown
    }

    #[tokio::test]
    async fn copy_puts_exactly_the_shown_text_on_the_clipboard() {
        let mut shown = shown("line one\nline two");

        let task = shown.copy(|copy| copy);

        assert_eq!(clipboard_writes(task), ["line one\nline two"]);
        assert!(shown.copied());
    }

    #[test]
    fn the_copied_mark_ends_with_its_own_copy_and_not_with_an_older_one() {
        let mut shown = shown("x");
        let _ = shown.copy(|copy| copy);
        let _ = shown.copy(|copy| copy);

        shown.copy_ended(1);
        assert!(shown.copied(), "the first copy's mark is stale");
        shown.copy_ended(2);
        assert!(!shown.copied());
    }

    #[test]
    fn edits_are_dropped_and_selections_are_kept() {
        let mut shown = shown("abc");

        shown.perform(Action::Edit(Edit::Insert('z')));
        shown.perform(Action::Edit(Edit::Backspace));
        assert_eq!(shown.content.text(), "abc");

        shown.perform(Action::Move(Motion::DocumentEnd));
        shown.perform(Action::SelectAll);
        assert_eq!(shown.content.selection().as_deref(), Some("abc"));
    }

    #[test]
    fn equal_text_keeps_the_selection_and_new_text_replaces_it() {
        let mut shown = shown("abc");
        shown.perform(Action::SelectAll);

        shown.set_text("abc".to_owned());
        assert_eq!(shown.content.selection().as_deref(), Some("abc"));

        shown.set_text("abcd".to_owned());
        assert_eq!(shown.content.selection(), None);
        assert_eq!(shown.text(), "abcd");
    }
}
