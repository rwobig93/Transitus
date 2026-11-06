//! A text query over named fields and the search bar that edits it.
//!
//! [`FieldFilter`] is view-only state: it is never saved and never counts as an edit. A field is
//! admitted when every word of the query occurs, ignoring case, somewhere in its label, its
//! notes or its value; the words may be spread over the three. An empty query admits everything.
//! [`search_bar`] draws the text field with a Clear button, shared by every list that filters.

use iced::widget::{self, row};
use iced::{Alignment, Element, Length};

use crate::style;
use crate::widgets::ui::ButtonKind;

const BAR_TEXT_SIZE: f32 = 13.0;
const BAR_GAP: f32 = 4.0;

/// The query a list is filtered with, split into lowercase words.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FieldFilter {
    query: String,
    words: Vec<String>,
}

impl FieldFilter {
    /// Replaces the query with `text`, as typed.
    pub fn set(&mut self, text: impl Into<String>) {
        self.query = text.into();
        self.words = self
            .query
            .split_whitespace()
            .map(str::to_lowercase)
            .collect();
    }

    /// Drops the query, so every field is admitted again.
    pub fn clear(&mut self) {
        self.set(String::new());
    }

    /// The query as typed, for the search field.
    pub fn query(&self) -> &str {
        &self.query
    }

    /// Whether the query has any word to look for.
    pub fn is_active(&self) -> bool {
        !self.words.is_empty()
    }

    /// Whether a field with this label, notes (its description or help text) and value passes.
    pub fn admits(&self, label: &str, notes: &str, value: &str) -> bool {
        self.admits_any(&[label, notes, value])
    }

    /// Whether every word of the query occurs in at least one of `texts`.
    pub fn admits_any(&self, texts: &[&str]) -> bool {
        if !self.is_active() {
            return true;
        }
        let haystack = texts
            .iter()
            .map(|text| text.to_lowercase())
            .collect::<Vec<_>>()
            .join("\n");
        self.words.iter().all(|word| haystack.contains(word))
    }
}

/// The search field with a Clear button once there is text. `on_input` receives the new text,
/// `on_clear` is sent by the button.
pub fn search_bar<'a, Message: Clone + 'a>(
    placeholder: &str,
    query: &str,
    id: widget::Id,
    clear_label: &'static str,
    on_input: impl Fn(String) -> Message + 'a,
    on_clear: Message,
) -> Element<'a, Message> {
    let input = style::text_field(placeholder, query)
        .id(id)
        .on_input(on_input)
        .size(BAR_TEXT_SIZE)
        .padding(3.0)
        .width(Length::Fill);
    let mut bar = row![input].spacing(BAR_GAP).align_y(Alignment::Center);
    if !query.is_empty() {
        bar = bar.push(
            ButtonKind::Secondary
                .compact(clear_label)
                .on_press(on_clear),
        );
    }
    bar.into()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn filter(query: &str) -> FieldFilter {
        let mut filter = FieldFilter::default();
        filter.set(query);
        filter
    }

    #[test]
    fn an_empty_or_blank_query_admits_everything() {
        for query in ["", "   "] {
            let filter = filter(query);
            assert!(!filter.is_active());
            assert!(filter.admits("Theme", "", ""));
        }
    }

    #[test]
    fn every_word_must_match_but_may_sit_in_different_fields() {
        let filter = filter("graphics direct3d");
        assert!(filter.admits("Graphics Backend", "tries Direct3D 12 first", ""));
        assert!(filter.admits("Graphics Backend", "", "Direct3D 12"));
        assert!(!filter.admits("Graphics Backend", "Vulkan", "Automatic"));
    }

    #[test]
    fn case_is_ignored_in_the_query_and_the_fields() {
        assert!(filter("TOOLTIP").admits("Tooltip delay", "", ""));
        assert!(filter("tooltip").admits("TOOLTIP DELAY", "", ""));
        assert!(filter("ÄPFEL").admits("", "äpfel", ""));
    }

    #[test]
    fn the_value_alone_can_match() {
        let filter = filter("vulkan");
        assert!(filter.admits("Graphics Backend", "", "Vulkan"));
        assert!(!filter.admits("Graphics Backend", "", "Software"));
    }

    #[test]
    fn a_word_does_not_match_across_two_fields() {
        assert!(!filter("onev").admits("one", "", "value"));
    }

    #[test]
    fn clearing_the_query_deactivates_the_filter() {
        let mut filter = filter("theme");
        assert!(filter.is_active());
        assert_eq!(filter.query(), "theme");
        filter.clear();
        assert!(!filter.is_active());
        assert_eq!(filter.query(), "");
        assert!(filter.admits("Window mode", "", ""));
    }
}
