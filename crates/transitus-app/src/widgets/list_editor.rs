//! An editable list of text entries: selectable rows, an input to add or change one entry and a
//! message under it when the entry is refused.
//!
//! [`ListEditor`] is the draft (entries, the selected row, the typed text and the refusal) and
//! [`ListEdit`] one change to it; what an entry may be and how the list is ordered is up to the
//! [`EntryRules`] the caller passes. [`ListEditor::view_matching`] draws the list for any message type
//! through a function from [`ListEdit`] to that message.

use std::cmp::Ordering;

use iced::widget::{column, container, row, text};
use iced::{Element, Length};

use crate::style;
use crate::widgets::key_button::key_button;
use crate::widgets::selection_cue::{DEFAULT_TEXT_SIZE, marked};
use crate::widgets::tab_strip::TAB_PADDING;
use crate::widgets::ui::ButtonKind;

/// What a list accepts and how it is ordered.
pub trait EntryRules {
    /// The entry `text` becomes, or why it is refused. `replacing` is the index of the entry the
    /// text replaces, `None` when it is added; `entries` holds all current entries.
    fn check(
        &self,
        entries: &[String],
        replacing: Option<usize>,
        text: &str,
    ) -> Result<String, &'static str>;

    /// The order of the rows.
    fn order(&self, a: &str, b: &str) -> Ordering;
}

/// One change to a [`ListEditor`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ListEdit {
    /// The text typed in the input.
    Input(String),
    /// Selects the row and loads its text into the input.
    Select(usize),
    /// Adds the typed text as a new entry.
    Add,
    /// Replaces the selected entry with the typed text.
    Update,
    /// Removes the selected entry.
    Remove,
}

/// The texts a [`ListEditor`] view shows.
#[derive(Clone, Copy, Debug)]
pub struct ListLabels {
    pub placeholder: &'static str,
    pub add: &'static str,
    pub update: &'static str,
    pub remove: &'static str,
    /// Shown while the list has no entry.
    pub empty: &'static str,
}

/// The draft of a list: ordered entries, the selected one and the input.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ListEditor {
    entries: Vec<String>,
    selected: Option<usize>,
    input: String,
    error: Option<&'static str>,
}

impl ListEditor {
    /// A list of `entries`, ordered by `rules`.
    pub fn new(entries: Vec<String>, rules: &dyn EntryRules) -> Self {
        let mut list = Self {
            entries,
            ..Self::default()
        };
        list.entries.sort_by(|a, b| rules.order(a, b));
        list
    }

    pub fn entries(&self) -> &[String] {
        &self.entries
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn selected(&self) -> Option<usize> {
        self.selected
    }

    /// The text typed in the input.
    pub fn input(&self) -> &str {
        &self.input
    }

    /// Why the last add or update was refused, until the next change.
    pub fn error(&self) -> Option<&'static str> {
        self.error
    }

    /// Applies `edit`; a refused add or update keeps the list and records why.
    pub fn apply(&mut self, edit: ListEdit, rules: &dyn EntryRules) {
        match edit {
            ListEdit::Input(text) => {
                self.input = text;
                self.error = None;
            }
            ListEdit::Select(index) => {
                if let Some(entry) = self.entries.get(index) {
                    self.input.clone_from(entry);
                    self.selected = Some(index);
                    self.error = None;
                }
            }
            ListEdit::Add => self.commit(None, rules),
            ListEdit::Update => {
                if let Some(index) = self.selected {
                    self.commit(Some(index), rules);
                }
            }
            ListEdit::Remove => {
                if let Some(index) = self.selected.filter(|&at| at < self.entries.len()) {
                    self.entries.remove(index);
                    self.deselect();
                }
            }
        }
    }

    /// Replaces the entries, ordered by `rules`, and clears the selection and the input.
    pub fn set_entries(&mut self, entries: Vec<String>, rules: &dyn EntryRules) {
        self.entries = entries;
        self.entries.sort_by(|a, b| rules.order(a, b));
        self.deselect();
    }

    fn commit(&mut self, replacing: Option<usize>, rules: &dyn EntryRules) {
        match rules.check(&self.entries, replacing, &self.input) {
            Ok(entry) => {
                match replacing {
                    Some(index) => self.entries[index].clone_from(&entry),
                    None => self.entries.push(entry.clone()),
                }
                self.entries.sort_by(|a, b| rules.order(a, b));
                self.selected = self.entries.iter().position(|kept| *kept == entry);
                self.input = entry;
                self.error = None;
            }
            Err(message) => self.error = Some(message),
        }
    }

    fn deselect(&mut self) {
        self.selected = None;
        self.input.clear();
        self.error = None;
    }

    /// The list drawn with its input and buttons, listing only the entries `shown` accepts (the
    /// others stay in the list). `map` turns an edit into the caller's message.
    pub fn view_matching<'a, Message: Clone + 'a>(
        &'a self,
        labels: ListLabels,
        map: fn(ListEdit) -> Message,
        shown: impl Fn(&str) -> bool,
    ) -> Element<'a, Message> {
        let mut rows = column![].spacing(style::SPACE_XS);
        for (index, entry) in self.entries.iter().enumerate() {
            if !shown(entry) {
                continue;
            }
            let chosen = self.selected() == Some(index);
            rows = rows.push(
                key_button(marked(text(entry), chosen, DEFAULT_TEXT_SIZE))
                    .width(Length::Fill)
                    .padding(TAB_PADDING)
                    .style(move |theme, status| style::nav_item(theme, status, chosen))
                    .on_press(map(ListEdit::Select(index))),
            );
        }
        if self.entries.is_empty() {
            rows = rows.push(text(labels.empty).style(crate::theme::secondary_text));
        }

        let mut input = style::text_field(labels.placeholder, self.input())
            .on_input(move |typed| map(ListEdit::Input(typed)))
            .width(Length::Fill);
        input = input.on_submit(map(if self.selected().is_some() {
            ListEdit::Update
        } else {
            ListEdit::Add
        }));
        let mut controls = row![
            input,
            ButtonKind::Secondary
                .button(labels.add)
                .on_press(map(ListEdit::Add)),
        ]
        .spacing(style::SPACE_SM)
        .align_y(iced::Alignment::Center);
        if self.selected().is_some() {
            controls = controls
                .push(
                    ButtonKind::Secondary
                        .button(labels.update)
                        .on_press(map(ListEdit::Update)),
                )
                .push(
                    ButtonKind::Danger
                        .button(labels.remove)
                        .on_press(map(ListEdit::Remove)),
                );
        }

        let mut content = column![container(rows).width(Length::Fill), controls]
            .spacing(style::SPACE_SM)
            .width(Length::Fill);
        if let Some(message) = self.error() {
            content = content.push(text(message).size(style::TEXT_SM).style(text::danger));
        }
        content.into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Entries of at most four characters, no repeats, sorted ignoring case.
    struct Short;

    impl EntryRules for Short {
        fn check(
            &self,
            entries: &[String],
            replacing: Option<usize>,
            text: &str,
        ) -> Result<String, &'static str> {
            let text = text.trim();
            if text.is_empty() || text.len() > 4 {
                return Err("bad length");
            }
            let taken = entries
                .iter()
                .enumerate()
                .any(|(at, entry)| Some(at) != replacing && entry == text);
            if taken {
                Err("taken")
            } else {
                Ok(text.to_owned())
            }
        }

        fn order(&self, a: &str, b: &str) -> Ordering {
            a.to_lowercase()
                .cmp(&b.to_lowercase())
                .then_with(|| a.cmp(b))
        }
    }

    fn list(entries: &[&str]) -> ListEditor {
        ListEditor::new(entries.iter().map(|e| (*e).to_owned()).collect(), &Short)
    }

    fn typed(list: &mut ListEditor, text: &str) {
        list.apply(ListEdit::Input(text.to_owned()), &Short);
    }

    fn entries(list: &ListEditor) -> Vec<&str> {
        list.entries().iter().map(String::as_str).collect()
    }

    #[test]
    fn entries_are_ordered_on_creation_and_after_every_change() {
        let mut list = list(&["b", "A", "a"]);
        assert_eq!(entries(&list), ["A", "a", "b"]);
        typed(&mut list, "B");
        list.apply(ListEdit::Add, &Short);
        assert_eq!(entries(&list), ["A", "a", "B", "b"]);
    }

    #[test]
    fn an_added_entry_is_selected_and_a_refused_one_is_reported_and_not_added() {
        let mut list = list(&["a"]);
        typed(&mut list, "b");
        list.apply(ListEdit::Add, &Short);
        assert_eq!(entries(&list), ["a", "b"]);
        assert_eq!(list.selected(), Some(1));
        assert_eq!(list.error(), None);

        typed(&mut list, "a");
        list.apply(ListEdit::Add, &Short);
        assert_eq!(entries(&list), ["a", "b"]);
        assert_eq!(list.error(), Some("taken"));
        typed(&mut list, "c");
        assert_eq!(list.error(), None, "typing clears the message");
    }

    #[test]
    fn selecting_loads_the_row_and_update_replaces_it_in_order() {
        let mut list = list(&["a", "b", "c"]);
        list.apply(ListEdit::Select(0), &Short);
        assert_eq!(list.input(), "a");
        typed(&mut list, "d");
        list.apply(ListEdit::Update, &Short);
        assert_eq!(entries(&list), ["b", "c", "d"]);
        assert_eq!(list.selected(), Some(2));
    }

    #[test]
    fn updating_to_the_same_text_is_not_a_repeat() {
        let mut list = list(&["a", "b"]);
        list.apply(ListEdit::Select(1), &Short);
        list.apply(ListEdit::Update, &Short);
        assert_eq!(entries(&list), ["a", "b"]);
        assert_eq!(list.error(), None);
    }

    #[test]
    fn remove_drops_the_selected_row_and_clears_the_input() {
        let mut list = list(&["a", "b", "c"]);
        list.apply(ListEdit::Select(1), &Short);
        list.apply(ListEdit::Remove, &Short);
        assert_eq!(entries(&list), ["a", "c"]);
        assert_eq!(list.selected(), None);
        assert_eq!(list.input(), "");
        list.apply(ListEdit::Remove, &Short);
        assert_eq!(
            entries(&list),
            ["a", "c"],
            "nothing selected removes nothing"
        );
    }

    #[test]
    fn the_view_builds_with_and_without_a_selection() {
        let labels = ListLabels {
            placeholder: "p",
            add: "Add",
            update: "Update",
            remove: "Remove",
            empty: "none",
        };
        let mut list = list(&["a"]);
        drop(list.view_matching(labels, |edit| edit, |_| true));
        list.apply(ListEdit::Select(0), &Short);
        typed(&mut list, "toolong");
        list.apply(ListEdit::Update, &Short);
        drop(list.view_matching(labels, |edit| edit, |_| true));
    }
}
