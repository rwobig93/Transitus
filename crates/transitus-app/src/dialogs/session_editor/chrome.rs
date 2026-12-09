//! What the session editor and the bulk properties editor share: the view state of an open form,
//! the Escape and Enter ladder and the discard question.

use std::collections::HashSet;

use super::Message;
use super::sections::SectionId;
use super::state::{CancelOutcome, Tab};
use crate::dialogs::ModalKeys;
use crate::dialogs::popup::{Popup, PopupButton};
use crate::strings;
use crate::widgets::field_filter::FieldFilter;

/// The view state around a form that is not part of the form: the selected tab, the pickers'
/// and the search's narrowing, when to show errors and the save and discard flow.
pub struct EditorChrome {
    pub(super) tab: Tab,
    pub(super) show_errors: bool,
    pub(super) confirm_discard: bool,
    pub(super) save_error: Option<String>,
    jump_filter: String,
    search: FieldFilter,
    /// The sections shown expanded; closing or opening one never marks the form dirty.
    open_sections: HashSet<SectionId>,
    /// Whether a search expands the sections it has hits in.
    expand_on_search: bool,
}

impl EditorChrome {
    pub(super) fn new() -> Self {
        Self {
            tab: Tab::General,
            show_errors: false,
            confirm_discard: false,
            save_error: None,
            jump_filter: String::new(),
            search: FieldFilter::default(),
            open_sections: SectionId::initially_open(true),
            expand_on_search: true,
        }
    }

    pub fn tab(&self) -> Tab {
        self.tab
    }

    pub fn jump_filter(&self) -> &str {
        &self.jump_filter
    }

    pub fn set_jump_filter(&mut self, filter: String) {
        self.jump_filter = filter;
    }

    pub fn search(&self) -> &FieldFilter {
        &self.search
    }

    /// Narrows the tabs to the fields that match `query`.
    pub fn set_search(&mut self, query: String) {
        self.search.set(query);
    }

    pub fn clear_search(&mut self) {
        self.search.clear();
    }

    /// Opens only General when `collapse_by_default`, else every section.
    pub fn set_collapse_sections(&mut self, collapse_by_default: bool) {
        self.open_sections = SectionId::initially_open(collapse_by_default);
    }

    pub fn open_sections(&self) -> &HashSet<SectionId> {
        &self.open_sections
    }

    pub fn set_open_sections(&mut self, open: HashSet<SectionId>) {
        self.open_sections = open;
    }

    pub fn open_section(&mut self, id: SectionId) {
        self.open_sections.insert(id);
    }

    pub fn expand_on_search(&self) -> bool {
        self.expand_on_search
    }

    pub fn set_expand_on_search(&mut self, expand: bool) {
        self.expand_on_search = expand;
    }

    pub fn toggle_section(&mut self, id: SectionId) {
        if !self.open_sections.remove(&id) {
            self.open_sections.insert(id);
        }
    }

    pub fn collapse_all_sections(&mut self) {
        self.open_sections.clear();
    }

    pub fn expand_all_sections(&mut self) {
        self.open_sections = SectionId::initially_open(false);
    }

    pub fn is_confirming_discard(&self) -> bool {
        self.confirm_discard
    }

    pub fn save_error(&self) -> Option<&str> {
        self.save_error.as_deref()
    }

    /// Closes at once when `dirty` is false or the discard question was already asked, and
    /// otherwise asks it.
    pub(super) fn ask_to_discard(&mut self, dirty: bool) -> CancelOutcome {
        if dirty && !self.confirm_discard {
            self.confirm_discard = true;
            CancelOutcome::Confirm
        } else {
            CancelOutcome::Close
        }
    }

    pub fn keep_editing(&mut self) {
        self.confirm_discard = false;
    }
}

/// The Escape and Enter keys of an editor window named `scope`. Escape always backs out and
/// Enter saves, except that it never discards.
pub(super) struct EditorKeys(&'static str);

impl EditorKeys {
    pub(super) fn new(scope: &'static str) -> Self {
        Self(scope)
    }

    fn base(&self) -> ModalKeys<Message> {
        ModalKeys::new(self.0)
            .with_tab_traversal()
            .find(Message::FocusFieldSearch)
    }

    /// While the form loads, Escape cancels and Enter does nothing.
    pub(super) fn loading(&self) -> ModalKeys<Message> {
        self.base().cancel(Message::Cancel)
    }

    /// A window that failed to load closes on either key.
    pub(super) fn failed(&self) -> ModalKeys<Message> {
        self.loading().default_action(Message::Cancel)
    }

    /// The discard question: both keys keep editing.
    pub(super) fn discarding(&self) -> ModalKeys<Message> {
        self.answering(Message::KeepEditing)
    }

    /// The first Escape drops the search; the next one cancels.
    pub(super) fn searching(&self) -> ModalKeys<Message> {
        self.base()
            .cancel(Message::FieldSearchCleared)
            .default_action(Message::Save)
    }

    pub(super) fn ready(&self) -> ModalKeys<Message> {
        self.loading().default_action(Message::Save)
    }

    /// A question of the form that both keys answer with `message`.
    pub(super) fn answering(&self, message: Message) -> ModalKeys<Message> {
        self.base().cancel(message.clone()).default_action(message)
    }
}

/// The discard question, over the form, as a popup of kind `scope`. "Keep editing" is its safe
/// answer: focused first and what Enter and Escape do.
pub(super) fn discard_question(scope: &'static str) -> Popup<'static, Message> {
    Popup::new(scope, strings::EDITOR_DISCARD_TITLE, Message::KeepEditing)
        .text(strings::EDITOR_DISCARD_PROMPT)
        .button(PopupButton::new(strings::EDITOR_KEEP_EDITING, Message::KeepEditing).safe())
        .button(PopupButton::new(strings::EDITOR_DISCARD, Message::Discard).danger())
}
