//! The review of a multi-line paste: a popup over the window that owns the terminal tab, with
//! the pasted text in an editable field.
//!
//! `Terminal::paste` holds a paste that has a line break (while the setting asks for it) as its
//! pending paste and sends nothing. [`PasteReviews::sync`] opens one [`PasteReview`] per such
//! tab, the app draws it with [`PasteReview::popup`] in the window that holds the tab, and the
//! answer goes back through `Terminal::resolve_paste`: the text as edited, which the terminal
//! sanitises again exactly like a fresh paste (ESC and other controls never reach the host,
//! whatever was typed into the editor), or nothing.
//!
//! The keyboard follows the popup contract of [`super::popup`]: Cancel has the focus and is the
//! Enter default, Escape cancels, and Paste needs a click or Tab to it and Enter or Space. Enter
//! inside the editor is a line break. The checkbox turns the setting off or on at once (the app
//! forwards it to the settings), whether the paste is then sent or not.
//!
//! The editor shows the text raw, so characters that draw nothing but change how it reads (zero
//! width and direction controls) are counted in a warning with a button that removes them. A
//! text over [`EDIT_LIMIT_BYTES`] is not loaded into the editor: the popup shows the escaped
//! start of it and pastes the whole text as it is.

use iced::widget::{column, container, row, space, text, text_editor};
use iced::{Element, Length};

use super::popup::{Popup, PopupButton};
use crate::strings;
use crate::style;
use crate::widgets::terminal::{
    PREVIEW_LINES, PreparedPaste, count_invisible, preview, remove_invisible,
};
use crate::widgets::ui::ButtonKind;
use crate::workspace::TabId;

/// The popup kind (widget state resets when it changes).
pub const SCOPE: &str = "paste-review";

/// Largest paste loaded into the editor, in bytes after sanitising.
pub const EDIT_LIMIT_BYTES: usize = 256 * 1024;

const WIDTH: f32 = 600.0;
const EDITOR_HEIGHT: f32 = 280.0;
const EDITOR_ID: &str = "paste-review-editor";

/// What the popup asks the app for.
#[derive(Clone, Debug, PartialEq)]
pub enum Message {
    /// An action in the editor of the review for this tab.
    Edit(TabId, text_editor::Action),
    /// Take the invisible characters out of the text.
    RemoveInvisible(TabId),
    /// The checkbox of the review for this tab: ask again for the next paste (`true`) or not.
    AskToggled(TabId, bool),
    /// Send the text.
    Paste(TabId),
    /// Send nothing (the Cancel button, Escape).
    Cancel(TabId),
}

/// How a review ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Answer {
    /// Send this text (to be sanitised by the terminal) to the tab.
    Paste(TabId, String),
    /// Send nothing.
    Cancel(TabId),
}

enum Text {
    Edit(text_editor::Content),
    /// Too big for the editor: the text as pasted (line breaks as CR) and what is shown of it.
    ReadOnly {
        original: String,
        preview: String,
    },
}

/// One paste under review.
pub struct PasteReview {
    tab: TabId,
    text: Text,
    bracketed: bool,
    lines: usize,
    has_break: bool,
    invisible: usize,
}

impl PasteReview {
    pub fn new(tab: TabId, paste: &PreparedPaste) -> Self {
        let text = paste.text();
        let text = if text.len() > EDIT_LIMIT_BYTES {
            Text::ReadOnly {
                original: text.to_owned(),
                preview: preview(text, true, PREVIEW_LINES),
            }
        } else {
            Text::Edit(text_editor::Content::with_text(&text.replace('\r', "\n")))
        };
        let mut review = Self {
            tab,
            text,
            bracketed: paste.is_bracketed(),
            lines: 1,
            has_break: true,
            invisible: 0,
        };
        review.refresh();
        review
    }

    /// The tab whose terminal holds the paste.
    pub fn tab(&self) -> TabId {
        self.tab
    }

    /// Whether the text can be edited (else it is shown and pasted as it is).
    pub fn is_editable(&self) -> bool {
        matches!(self.text, Text::Edit(_))
    }

    /// The text to send now: the editor's, or the pasted text of a review-only paste.
    pub fn current_text(&self) -> String {
        match &self.text {
            Text::Edit(content) => content.text(),
            Text::ReadOnly { original, .. } => original.clone(),
        }
    }

    /// Lines and invisible characters change only when the text does.
    fn refresh(&mut self) {
        let text = self.current_text();
        self.lines = line_count(&text);
        self.has_break = text.contains(['\r', '\n']);
        self.invisible = count_invisible(&text);
    }

    fn edit(&mut self, action: text_editor::Action) {
        let Text::Edit(content) = &mut self.text else {
            return;
        };
        let edits = action.is_edit();
        content.perform(action);
        if edits {
            self.refresh();
        }
    }

    fn remove_invisible(&mut self) {
        if let Text::Edit(content) = &mut self.text {
            *content = text_editor::Content::with_text(&remove_invisible(&content.text()));
            self.refresh();
        }
    }

    /// The popup for this review; `ask` is the setting as it is now.
    pub fn popup(&self, ask: bool) -> Popup<'_, Message> {
        let tab = self.tab;
        Popup::new(
            SCOPE,
            strings::paste_review_title(self.lines, self.has_break),
            Message::Cancel(tab),
        )
        .body(self.body())
        .check(strings::PASTE_REVIEW_ASK, ask, move |on| {
            Message::AskToggled(tab, on)
        })
        .button(PopupButton::new(strings::TERMINAL_PROMPT_CANCEL, Message::Cancel(tab)).safe())
        .button(PopupButton::new(
            strings::TERMINAL_PASTE_ACCEPT,
            Message::Paste(tab),
        ))
        .width(WIDTH)
    }

    fn body(&self) -> Element<'_, Message> {
        let tab = self.tab;
        let small = |content: String| text(content).size(style::TEXT_SM);
        let mut body = column![
            text(strings::terminal_paste_note(self.bracketed)).size(style::TEXT_BASE),
            small(match self.text {
                Text::Edit(_) => strings::PASTE_REVIEW_EDIT_HINT.to_owned(),
                Text::ReadOnly { .. } => strings::paste_review_read_only(EDIT_LIMIT_BYTES),
            })
            .style(crate::theme::secondary_text),
        ]
        .spacing(style::SPACE_XS);
        let field: Element<'_, Message> = match &self.text {
            Text::Edit(content) => text_editor(content)
                .id(EDITOR_ID)
                .on_action(move |action| Message::Edit(tab, action))
                .style(style::text_editor)
                .height(Length::Fixed(EDITOR_HEIGHT))
                .into(),
            Text::ReadOnly { preview, .. } => container(
                style::scroll_form(text(preview.as_str()).size(style::TEXT_SM)).width(Length::Fill),
            )
            .height(Length::Fixed(EDITOR_HEIGHT))
            .padding(6)
            .width(Length::Fill)
            .style(style::card)
            .into(),
        };
        body = body.push(field);
        if self.invisible > 0 {
            let mut warning = row![
                small(strings::paste_review_invisible(self.invisible)).style(text::warning),
                space::horizontal()
            ]
            .spacing(style::SPACE_SM)
            .align_y(iced::Alignment::Center);
            if self.is_editable() {
                warning = warning.push(
                    ButtonKind::Secondary
                        .button(strings::PASTE_REVIEW_REMOVE_INVISIBLE)
                        .on_press(Message::RemoveInvisible(tab)),
                );
            }
            body = body.push(warning);
        }
        body.push(
            small(strings::PASTE_REVIEW_ASK_HINT.to_owned()).style(crate::theme::secondary_text),
        )
        .into()
    }
}

/// Lines of `text` (CR, LF and CRLF end one; a trailing break does not start another).
fn line_count(text: &str) -> usize {
    let mut lines = 1;
    let mut chars = text.trim_end_matches(['\r', '\n']).chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                lines += 1;
            }
            '\n' => lines += 1,
            _ => {}
        }
    }
    lines
}

/// The reviews that are open, one per terminal tab at most.
#[derive(Default)]
pub struct PasteReviews {
    open: Vec<PasteReview>,
}

impl PasteReviews {
    /// Whether any review is open (a modal as long as it is).
    pub fn is_open(&self) -> bool {
        !self.open.is_empty()
    }

    /// Matches the open reviews to the pastes the terminals hold: opens one for each new pending
    /// paste and drops those whose tab has none any more (closed, or resolved elsewhere).
    /// Returns whether a review opened, so the caller focuses it.
    pub fn sync<'a>(
        &mut self,
        pending: impl IntoIterator<Item = (TabId, &'a PreparedPaste)>,
    ) -> bool {
        let pending: Vec<_> = pending.into_iter().collect();
        self.open
            .retain(|review| pending.iter().any(|(tab, _)| *tab == review.tab));
        let before = self.open.len();
        for (tab, paste) in pending {
            if !self.open.iter().any(|review| review.tab == tab) {
                self.open.push(PasteReview::new(tab, paste));
            }
        }
        self.open.len() > before
    }

    /// The first review whose tab `owns` (the tabs of one window).
    pub fn find(&self, owns: impl Fn(TabId) -> bool) -> Option<&PasteReview> {
        self.open.iter().find(|review| owns(review.tab))
    }

    /// Applies a popup message; the answer when it ends a review. The checkbox is the app's.
    pub fn update(&mut self, message: Message) -> Option<Answer> {
        match message {
            Message::Edit(tab, action) => {
                if let Some(review) = self.get_mut(tab) {
                    review.edit(action);
                }
                None
            }
            Message::RemoveInvisible(tab) => {
                if let Some(review) = self.get_mut(tab) {
                    review.remove_invisible();
                }
                None
            }
            Message::AskToggled(..) => None,
            Message::Paste(tab) => {
                let review = self.take(tab)?;
                Some(Answer::Paste(tab, review.current_text()))
            }
            Message::Cancel(tab) => {
                self.take(tab);
                Some(Answer::Cancel(tab))
            }
        }
    }

    fn get_mut(&mut self, tab: TabId) -> Option<&mut PasteReview> {
        self.open.iter_mut().find(|review| review.tab == tab)
    }

    fn take(&mut self, tab: TabId) -> Option<PasteReview> {
        let at = self.open.iter().position(|review| review.tab == tab)?;
        Some(self.open.remove(at))
    }
}

#[cfg(test)]
mod tests {
    use iced::keyboard::key::Named;
    use iced::widget::text_editor::{Action, Edit};

    use super::*;
    use crate::dialogs::keys::harness::{Ui, press};
    use crate::dialogs::popup::{focus_id, over};
    use crate::widgets::key_button::key_button;

    fn tab() -> TabId {
        TabId::test(1)
    }

    fn paste(raw: &str) -> PreparedPaste {
        PreparedPaste::new(raw, true).expect("text")
    }

    fn review(raw: &str) -> PasteReview {
        PasteReview::new(tab(), &paste(raw))
    }

    fn base() -> Element<'static, Message> {
        key_button(text("Base")).id("base-button").into()
    }

    fn open(review: &PasteReview) -> Ui<'_, Message> {
        let mut ui = Ui::new(over(base(), review.popup(true)));
        ui.focus(focus_id(SCOPE));
        ui
    }

    fn typed(text: &str) -> Action {
        Action::Edit(Edit::Paste(std::sync::Arc::new(text.to_owned())))
    }

    #[test]
    fn the_editor_round_trips_the_pasted_text() {
        for raw in [
            "echo a\necho b\n",
            "echo a\r\necho b",
            "one\n\n\ntwo\n\n",
            "\nleading and trailing\n",
            "tab\there\nunicode \u{4e2d}\u{6587} \u{1f600}\n",
        ] {
            let original = paste(raw);
            let review = PasteReview::new(tab(), &original);

            let back = PreparedPaste::new(&review.current_text(), true).expect("text");

            assert_eq!(back.text(), original.text(), "{raw:?}");
        }
        let editor = text_editor::Content::<iced::Renderer>::with_text("a\nb\n");
        assert_eq!(editor.text(), "a\nb\n", "a trailing line break is kept");
    }

    #[test]
    fn typing_changes_the_title_and_the_text_that_is_sent() {
        let mut reviews = PasteReviews::default();
        assert!(reviews.sync([(tab(), &paste("one\ntwo\n"))]));
        assert_eq!(reviews.find(|_| true).map(|r| r.lines), Some(2));

        let _ = reviews.update(Message::Edit(tab(), Action::SelectAll));
        let _ = reviews.update(Message::Edit(tab(), typed("ls")));
        let review = reviews.find(|_| true).expect("open");
        assert_eq!((review.lines, review.has_break), (1, false));
        assert_eq!(
            strings::paste_review_title(review.lines, review.has_break),
            "Paste 1 line?"
        );

        assert_eq!(
            reviews.update(Message::Paste(tab())),
            Some(Answer::Paste(tab(), "ls".to_owned()))
        );
        assert!(!reviews.is_open());
    }

    #[test]
    fn the_paste_buttons_are_visible_at_the_smallest_window_size() {
        let review = review(&"a line of text\n".repeat(200));
        let window = iced::Size::new(640.0, 400.0);
        let mut ui = Ui::sized(review.popup(true).view(), window);
        let mut shown = Buttons::default();

        ui.operate(&mut shown);

        let buttons: Vec<_> = shown.0.iter().rev().take(2).collect();
        assert_eq!(buttons.len(), 2);
        for button in buttons {
            assert!(
                button.y >= 0.0 && button.y + button.height <= window.height,
                "{button:?}"
            );
        }
    }

    /// The bounds of every focus stop, in order.
    #[derive(Default)]
    struct Buttons(Vec<iced::Rectangle>);

    impl iced::advanced::widget::Operation for Buttons {
        fn focusable(
            &mut self,
            _: Option<&iced::advanced::widget::Id>,
            bounds: iced::Rectangle,
            _: &mut dyn iced::advanced::widget::operation::Focusable,
        ) {
            self.0.push(bounds);
        }

        fn traverse(
            &mut self,
            operate: &mut dyn FnMut(&mut dyn iced::advanced::widget::Operation),
        ) {
            operate(self);
        }
    }

    #[test]
    fn cancel_is_the_default_button() {
        let review = review("one\ntwo");

        let mut ui = open(&review);
        assert_eq!(ui.tap(Named::Enter), [Message::Cancel(tab())]);

        // Nothing focused: the popup's Enter default is still Cancel, never Paste.
        let mut ui = Ui::new(over(base(), review.popup(true)));
        let sent = ui.tap(Named::Enter);
        assert_eq!(sent, [Message::Cancel(tab())]);
    }

    #[test]
    fn escape_cancels() {
        let review = review("one\ntwo");
        let mut ui = open(&review);

        let sent = ui.send(&[press(Named::Escape, false)], None);
        assert_eq!(sent, [Message::Cancel(tab())]);

        // From inside the editor too.
        ui.focus(EDITOR_ID);
        assert_eq!(ui.focused(), Some(Ui::<Message>::named(EDITOR_ID)));
        let sent = ui.send(&[press(Named::Escape, false)], None);
        assert_eq!(sent, [Message::Cancel(tab())]);
    }

    #[test]
    fn tab_then_enter_pastes() {
        let review = review("one\ntwo");
        let mut ui = open(&review);
        let cancel = ui.focused_position().expect("Cancel is focused");

        ui.tab();
        assert_eq!(
            ui.focused_position(),
            Some(cancel + 1),
            "Paste follows Cancel"
        );
        let sent = ui.tap(Named::Enter);
        assert_eq!(sent, [Message::Paste(tab())]);
    }

    #[test]
    fn the_checkbox_reports_the_new_value() {
        let review = review("one\ntwo");
        let mut ui = Ui::new(over(base(), review.popup(true)));
        let boxes = ui.focusables().len();
        assert!(boxes >= 4, "editor, box, Cancel and Paste");

        // Editor, then the box.
        ui.tab();
        ui.tab();
        let sent = ui.tap(Named::Space);
        assert_eq!(sent, [Message::AskToggled(tab(), false)]);
    }

    #[test]
    fn an_oversized_paste_is_review_only() {
        let big = format!("head\n{}", "x".repeat(EDIT_LIMIT_BYTES));
        let original = paste(&big);
        let mut review = PasteReview::new(tab(), &original);
        assert!(!review.is_editable());
        let editable = PasteReview::new(tab(), &paste("head\nsmall"));
        let (read_only, with_editor) = (
            Ui::new(over(base(), review.popup(true))).focusables().len(),
            Ui::new(over(base(), editable.popup(true)))
                .focusables()
                .len(),
        );
        assert_eq!(with_editor, read_only + 1, "no editor in the popup");

        review.edit(typed("ignored"));
        review.remove_invisible();
        assert_eq!(review.current_text(), original.text(), "pasted as it is");
        assert_eq!(review.lines, 2);
    }

    #[test]
    fn invisible_characters_are_counted_and_removable() {
        let mut review = review("a\u{202e}b\nc\u{200b}d\n");
        assert_eq!(review.invisible, 2);
        let with_warning = Ui::new(over(base(), review.popup(true))).focusables().len();
        let clean = PasteReview::new(tab(), &paste("ab\ncd\n"));
        assert_eq!(clean.invisible, 0);
        assert_eq!(
            with_warning,
            Ui::new(over(base(), clean.popup(true))).focusables().len() + 1,
            "the Remove them button"
        );

        review.remove_invisible();

        assert_eq!(review.invisible, 0);
        assert_eq!(review.current_text(), "ab\ncd\n");

        // A review-only paste warns too, but cannot be changed.
        let big = format!("a\u{202e}\n{}", "x".repeat(EDIT_LIMIT_BYTES));
        let mut review = PasteReview::new(tab(), &paste(&big));
        assert_eq!(review.invisible, 1);
        review.remove_invisible();
        assert_eq!(review.invisible, 1);
    }

    #[test]
    fn reviews_follow_the_pending_pastes_of_the_terminals() {
        let (one, two) = (paste("a\nb"), paste("c\nd"));
        let other = TabId::test(2);
        let mut reviews = PasteReviews::default();

        assert!(reviews.sync([(tab(), &one), (other, &two)]));
        assert!(!reviews.sync([(tab(), &one), (other, &two)]), "nothing new");
        assert!(reviews.find(|tab| tab == other).is_some());
        assert!(reviews.find(|tab| tab == TabId::test(3)).is_none());

        // The tab closed: its review goes, the other stays.
        assert!(!reviews.sync([(other, &two)]));
        assert!(reviews.find(|id| id == tab()).is_none());
        assert_eq!(
            reviews.update(Message::Cancel(other)),
            Some(Answer::Cancel(other))
        );
        assert!(!reviews.is_open());
        assert_eq!(reviews.update(Message::Paste(other)), None, "already ended");
    }

    #[test]
    fn line_counts_follow_the_terminal_rule() {
        for (text, lines) in [
            ("a", 1),
            ("a\n", 1),
            ("a\nb", 2),
            ("a\r\nb\r\n", 2),
            ("a\rb\rc", 3),
            ("a\n\nb", 3),
            ("", 1),
        ] {
            assert_eq!(line_count(text), lines, "{text:?}");
        }
    }
}
