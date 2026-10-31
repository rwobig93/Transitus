//! The text of the Send to sessions box: an editable text of one or more lines.
//!
//! [`SendText`] keeps the iced editor content the box draws and a copy of its text, so the panel
//! reads a `&str` without rebuilding the text of the content on every look. The copy has one line
//! separator, `\n`, whatever a paste brought.

use std::fmt;

use iced::widget::text_editor::{Action, Content, Cursor, Edit, Motion, Position};

/// What the user did in a text box. Its `Debug` output is redacted, since an edit carries typed
/// and pasted text.
#[derive(Clone)]
pub struct EditAction(pub Action);

impl fmt::Debug for EditAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

/// The text in the box and the editor state that shows it.
#[derive(Default)]
pub struct SendText {
    content: Content,
    text: String,
}

/// The text with the caret at its end, as a copy starts out.
impl Clone for SendText {
    fn clone(&self) -> Self {
        let mut copy = Self::default();
        copy.set(&self.text);
        copy
    }
}

impl fmt::Debug for SendText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("SendText").field(&self.text).finish()
    }
}

impl SendText {
    /// What the editor widget draws and edits.
    pub fn content(&self) -> &Content {
        &self.content
    }

    /// The text, with `\n` between lines.
    pub fn as_str(&self) -> &str {
        &self.text
    }

    pub fn is_empty(&self) -> bool {
        self.text.is_empty()
    }

    /// How many lines the text has; an empty box has one.
    pub fn line_count(&self) -> usize {
        self.content.line_count()
    }

    /// The line the caret is on, counting from 0.
    pub fn caret_line(&self) -> usize {
        self.content.cursor().position.line
    }

    /// Whether part of the text is selected.
    pub fn has_selection(&self) -> bool {
        self.content.cursor().selection.is_some()
    }

    /// Applies what the user did in the editor.
    pub fn edit(&mut self, action: Action) {
        self.content.perform(action);
        self.refresh();
    }

    /// Types `text` at the caret, in place of the selection if there is one.
    pub fn insert(&mut self, text: &str) {
        self.edit(Action::Edit(Edit::Paste(text.to_owned().into())));
    }

    /// Adds `text` at the end, whatever the caret or the selection.
    pub fn append(&mut self, text: &str) {
        self.content.perform(Action::Move(Motion::DocumentEnd));
        self.insert(text);
    }

    /// Replaces the text; the caret goes to its end.
    pub fn set(&mut self, text: &str) {
        let text = Self::normalised(text);
        self.content = Content::with_text(&text);
        let last = self.content.line_count().saturating_sub(1);
        let column = self
            .content
            .line(last)
            .map_or(0, |line| line.text.chars().count());
        self.content.move_to(Cursor {
            position: Position { line: last, column },
            selection: None,
        });
        self.text = text;
    }

    pub fn clear(&mut self) {
        self.content = Content::new();
        self.text.clear();
    }

    fn refresh(&mut self) {
        self.text = Self::normalised(&self.content.text());
    }

    /// `text` with a `\r\n` or a lone `\r` as `\n`.
    fn normalised(text: &str) -> String {
        text.replace("\r\n", "\n").replace('\r', "\n")
    }
}

#[cfg(test)]
mod tests {
    use iced::widget::text_editor::{Edit, Motion};

    use super::*;

    fn typed(text: &mut SendText, characters: &str) {
        for character in characters.chars() {
            text.edit(Action::Edit(Edit::Insert(character)));
        }
    }

    #[test]
    fn editing_updates_the_text_and_enter_starts_a_line() {
        let mut text = SendText::default();

        typed(&mut text, "ab");
        text.edit(Action::Edit(Edit::Enter));
        typed(&mut text, "c");

        assert_eq!(text.as_str(), "ab\nc");
        assert_eq!((text.line_count(), text.caret_line()), (2, 1));
        assert!(!text.is_empty());
    }

    #[test]
    fn set_replaces_the_text_and_puts_the_caret_at_its_end() {
        let mut text = SendText::default();
        typed(&mut text, "old");

        text.set("one\ntwo");

        assert_eq!(text.as_str(), "one\ntwo");
        assert_eq!(text.caret_line(), 1);
        typed(&mut text, "!");
        assert_eq!(
            text.as_str(),
            "one\ntwo!",
            "typing continues after the last character"
        );
    }

    #[test]
    fn insert_types_at_the_caret_and_replaces_a_selection() {
        let mut text = SendText::default();
        text.set("abcd");
        text.edit(Action::Move(Motion::Left));
        text.edit(Action::Move(Motion::Left));

        text.insert("-");
        assert_eq!(text.as_str(), "ab-cd");
        typed(&mut text, "!");
        assert_eq!(
            text.as_str(),
            "ab-!cd",
            "the caret moved past what was inserted"
        );

        text.edit(Action::Select(Motion::Right));
        text.insert("X");
        assert_eq!(text.as_str(), "ab-!Xd");

        text.clear();
        text.insert("only");
        assert_eq!(text.as_str(), "only");
    }

    #[test]
    fn append_goes_to_the_end_whatever_the_caret_or_the_selection() {
        let mut text = SendText::default();
        text.set("abcd");
        text.edit(Action::Move(Motion::DocumentStart));

        text.append("-");
        assert_eq!(text.as_str(), "abcd-");

        text.edit(Action::SelectAll);
        text.append("!");
        assert_eq!(text.as_str(), "abcd-!", "a selection is kept, not replaced");
        typed(&mut text, "?");
        assert_eq!(
            text.as_str(),
            "abcd-!?",
            "the caret ends after what was added"
        );

        let mut empty = SendText::default();
        empty.append("x");
        assert_eq!(empty.as_str(), "x");
    }

    #[test]
    fn a_clone_has_the_text_and_the_caret_at_its_end() {
        let mut text = SendText::default();
        text.set("one\ntwo");
        text.edit(Action::Move(Motion::DocumentStart));

        let mut copy = text.clone();

        assert_eq!(copy.as_str(), "one\ntwo");
        assert_eq!(copy.caret_line(), 1);
        typed(&mut copy, "!");
        assert_eq!(copy.as_str(), "one\ntwo!");
        assert_eq!(text.as_str(), "one\ntwo", "the original is untouched");
        assert_eq!(format!("{copy:?}"), "SendText(\"one\\ntwo!\")");
    }

    #[test]
    fn a_pasted_crlf_or_cr_is_one_separator_each() {
        let mut text = SendText::default();

        text.set("a\r\nb\rc\n");
        assert_eq!(text.as_str(), "a\nb\nc\n");

        text.clear();
        text.edit(Action::Edit(Edit::Paste("x\r\ny".to_owned().into())));
        assert_eq!(text.as_str(), "x\ny");
    }

    #[test]
    fn the_caret_line_follows_moves_and_a_selection_is_reported() {
        let mut text = SendText::default();
        text.set("a\nb\nc");
        assert_eq!(text.caret_line(), 2);

        text.edit(Action::Move(Motion::Up));
        assert_eq!(text.caret_line(), 1);
        text.edit(Action::Move(Motion::DocumentStart));
        assert_eq!(text.caret_line(), 0);
        assert!(!text.has_selection());

        text.edit(Action::SelectAll);
        assert!(text.has_selection());
    }

    #[test]
    fn clearing_leaves_an_empty_one_line_box() {
        let mut text = SendText::default();
        text.set("a\nb");

        text.clear();

        assert!(text.is_empty());
        assert_eq!((text.line_count(), text.caret_line()), (1, 0));
    }
}
