//! The widgets the editor's tabs share: a labelled field row that applies the settings screen's
//! lock pattern, and a pick list over choices with owned labels.

use std::fmt;

use iced::widget::{column, row, text};
use iced::{Element, Length};

use super::Message;
use super::form::{FieldId, FormError, SessionForm};
use crate::settings_screen::RowState;
use crate::strings;
use crate::widgets::key_select::key_select;

/// A pick-list option: a value with the label shown for it. Two choices are equal when their
/// values are, whatever their labels.
#[derive(Clone, Debug)]
pub struct Choice<T> {
    pub value: T,
    pub label: String,
}

impl<T: PartialEq> PartialEq for Choice<T> {
    fn eq(&self, other: &Self) -> bool {
        self.value == other.value
    }
}

impl<T> fmt::Display for Choice<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.label)
    }
}

/// A pick list of `options` with `current` selected (nothing when `None` or not offered).
pub fn choice_list<'a, T>(
    options: Vec<Choice<T>>,
    current: Option<&T>,
    on_select: impl Fn(T) -> Message + 'a,
) -> Element<'a, Message>
where
    T: Clone + PartialEq + 'a,
{
    let selected = current.and_then(|value| options.iter().find(|c| &c.value == value).cloned());
    key_select(options, selected, move |choice: Choice<T>| {
        on_select(choice.value)
    })
    .placeholder(strings::EDITOR_CHOOSE)
    .width(Length::Fill)
    .into()
}

/// A small explanatory line under a row.
pub fn note<'a>(content: &'static str) -> Element<'a, Message> {
    text(content)
        .size(12)
        .style(crate::theme::secondary_text)
        .into()
}

/// What the tabs need to draw a field: the form (its values and each field's lock state) and
/// the errors to show.
pub struct FieldView<'f> {
    pub form: &'f SessionForm,
    /// Empty until the user first tries to save.
    pub errors: &'f [FormError],
}

impl FieldView<'_> {
    /// One labelled row. An editable field shows `control()`; a locked or fixed one shows
    /// `shown` as plain text with no way to edit it, like the settings screen, and a locked one
    /// adds the lock badge and note.
    pub fn row<'a>(
        &self,
        field: FieldId,
        label: &'static str,
        shown: String,
        control: impl FnOnce() -> Element<'a, Message>,
    ) -> Element<'a, Message> {
        let state = self.form.field_state(field);
        let control = if state == RowState::Editable {
            control()
        } else {
            text(shown).into()
        };
        let mut line = row![text(label).width(160), control].spacing(12);
        if state == RowState::AdminLocked {
            line = line.push(text(strings::LOCKED_BADGE).style(text::warning));
        }
        let mut cell = column![line].spacing(2);
        if state == RowState::AdminLocked {
            cell = cell.push(
                text(strings::LOCKED_BY_POLICY)
                    .size(12)
                    .style(crate::theme::secondary_text),
            );
        }
        if let Some(error) = self.errors.iter().find(|error| error.field == field) {
            cell = cell.push(
                text(strings::form_error(error.kind))
                    .size(12)
                    .style(text::danger),
            );
        }
        cell.into()
    }
}
