//! The control of one form field: a line or an editor for text and numbers, a check for yes or
//! no, rows for one choice and checks for several, a masked field for a secret. The script
//! dialogs and the Properties window (a parameter's default) both draw a field with it, over the
//! same [`Entry`] state, so the two never disagree about what a field accepts.
//!
//! Every string the field declares goes through [`PlainText::clean`] on its way in.

use iced::widget::{Column, space, text, text_editor};
use iced::{Element, Length};
use transitus_script::api::{FormChoice, FormField, FormFieldType, PlainText};

use super::draft::{Edit, Entry, Standing};
use crate::dialogs::secret_field::SecretField;
use crate::style;
use crate::widgets::key_button::key_button;
use crate::widgets::key_check::key_check;
use crate::widgets::selection_cue::{DEFAULT_TEXT_SIZE, marked};
use crate::widgets::ui::ButtonKind;

const EDITOR_HEIGHT: f32 = 120.0;

/// `text` as one line of plain text.
pub fn plain(text: &str) -> String {
    PlainText::clean(text, false)
}

/// A label the script gave, or `fallback`.
pub fn labelled(label: Option<&str>, fallback: &str) -> String {
    label
        .map(plain)
        .filter(|label| !label.trim().is_empty())
        .unwrap_or_else(|| plain(fallback))
}

/// The look of a pick row: the picked one is emphasised.
pub fn pick_kind(picked: bool) -> ButtonKind {
    if picked {
        ButtonKind::Primary
    } else {
        ButtonKind::Secondary
    }
}

/// Hands out a focus id once, to the first control that can take it; a slot without an id
/// hands out nothing.
pub struct FocusSlot {
    id: Option<&'static str>,
    taken: bool,
}

impl FocusSlot {
    pub fn new(id: &'static str) -> Self {
        Self {
            id: Some(id),
            taken: false,
        }
    }

    /// A slot that never gives a control an id.
    pub fn none() -> Self {
        Self {
            id: None,
            taken: false,
        }
    }

    /// The id, the first time it is asked for.
    pub fn take(&mut self) -> Option<&'static str> {
        if std::mem::replace(&mut self.taken, true) {
            None
        } else {
            self.id
        }
    }

    /// Whether a control took the id.
    pub fn is_taken(&self) -> bool {
        self.taken && self.id.is_some()
    }
}

/// The control of `field` showing `entry`; `on_edit` turns an edit into the owner's message.
/// A yes-or-no field is a check labelled `label`; the other kinds leave the label to the owner.
pub fn control<'a, M, E>(
    field: &'a FormField,
    entry: &'a Entry,
    label: String,
    on_edit: E,
    focus: &mut FocusSlot,
) -> Element<'a, M>
where
    M: Clone + 'a,
    E: Fn(Edit) -> M + Clone + 'a,
{
    match (field.field_type, entry) {
        (FormFieldType::Boolean, Entry::Check(checked)) => {
            let mut check = key_check(*checked)
                .label(label)
                .on_toggle(move |on| on_edit(Edit::Check(on)));
            if let Some(id) = focus.take() {
                check = check.id(id);
            }
            check.into()
        }
        (FormFieldType::Choice, Entry::Pick(picked)) => {
            choice_rows(field, picked.as_deref(), on_edit, focus)
        }
        (FormFieldType::Multichoice, Entry::Many(flags)) => many_rows(field, flags, on_edit, focus),
        (FormFieldType::Secret, Entry::Secret(typed)) => {
            secret_control(typed, on_edit, focus.take())
        }
        _ => text_control(entry, "", on_edit, focus.take()),
    }
}

/// The typing control of a text entry: a line, or an editor for several.
pub fn text_control<'a, M, E>(
    entry: &'a Entry,
    placeholder: &str,
    on_edit: E,
    focus: Option<&'static str>,
) -> Element<'a, M>
where
    M: Clone + 'a,
    E: Fn(Edit) -> M + 'a,
{
    match entry {
        Entry::Lines(content) => {
            let mut editor = text_editor(content)
                .placeholder(placeholder.to_owned())
                .on_action(move |action| on_edit(Edit::Editor(action)))
                .style(style::text_editor)
                .height(Length::Fixed(EDITOR_HEIGHT));
            if let Some(id) = focus {
                editor = editor.id(id);
            }
            editor.into()
        }
        Entry::Text(value) => {
            let mut field = style::text_field(placeholder, value)
                .on_input(move |text| on_edit(Edit::Text(text)));
            if let Some(id) = focus {
                field = field.id(id);
            }
            field.into()
        }
        _ => space().into(),
    }
}

/// A masked secret field that is never shown in clear.
pub fn secret_control<'a, M, E>(
    typed: &'a SecretField,
    on_edit: E,
    focus: Option<&'static str>,
) -> Element<'a, M>
where
    M: Clone + 'a,
    E: Fn(Edit) -> M + 'a,
{
    let field = typed
        .masked("")
        .on_input(move |text| on_edit(Edit::Secret(text)));
    match focus {
        Some(id) => field.id(id).into(),
        None => field.into(),
    }
}

/// Why an entry breaks its field's rules, when it does.
pub fn error_line<'a, M: 'a>(standing: &Standing) -> Option<Element<'a, M>> {
    match standing {
        Standing::Invalid(message) => Some(
            text(plain(message))
                .size(style::TEXT_SM)
                .style(text::danger)
                .into(),
        ),
        Standing::Ready(_) | Standing::Missing => None,
    }
}

fn choice_label(choice: &FormChoice) -> String {
    labelled(choice.label.as_deref(), &choice.value)
}

/// One row per declared choice; only a declared choice can be picked.
fn choice_rows<'a, M, E>(
    field: &'a FormField,
    picked: Option<&str>,
    on_edit: E,
    focus: &mut FocusSlot,
) -> Element<'a, M>
where
    M: Clone + 'a,
    E: Fn(Edit) -> M + 'a,
{
    let mut list = Column::new().spacing(style::SPACE_XS);
    for choice in field.choices.iter().flatten() {
        let is_picked = picked == Some(choice.value.as_str());
        let mut row = key_button(marked(
            text(choice_label(choice)),
            is_picked,
            DEFAULT_TEXT_SIZE,
        ))
        .width(Length::Fill)
        .style(pick_kind(is_picked).style())
        .on_press(on_edit(Edit::Pick(choice.value.clone())));
        if let Some(id) = focus.take() {
            row = row.id(id);
        }
        list = list.push(row);
    }
    list.into()
}

/// One check per declared choice.
fn many_rows<'a, M, E>(
    field: &'a FormField,
    flags: &[bool],
    on_edit: E,
    focus: &mut FocusSlot,
) -> Element<'a, M>
where
    M: Clone + 'a,
    E: Fn(Edit) -> M + Clone + 'a,
{
    let mut list = Column::new().spacing(style::SPACE_XS);
    for (at, (choice, checked)) in field.choices.iter().flatten().zip(flags).enumerate() {
        let on_edit = on_edit.clone();
        let mut check = key_check(*checked)
            .label(choice_label(choice))
            .on_toggle(move |on| on_edit(Edit::Toggle(at, on)));
        if let Some(id) = focus.take() {
            check = check.id(id);
        }
        list = list.push(check);
    }
    list.into()
}
