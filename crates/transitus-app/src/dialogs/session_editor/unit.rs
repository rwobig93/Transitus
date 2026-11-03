//! The draft and the rows of one inheritable unit on a protocol tab.
//!
//! A [`Unit`] holds what the session stores for the unit: nothing while it inherits, a value once
//! the user sets it. The value a row shows for an unset unit is the resolved one, which the form
//! keeps in its [`Resolution`](super::inherit::Resolution); [`UnitRows`] reads it from there and
//! builds the row: the control shows the resolved value until it is set, the line under it names
//! where that value comes from, and a set unit offers "Reset to inherited".

use iced::Element;
use transitus_core::model::Source;
use transitus_core::profiles::protocol::{FieldSource, Resolved};

use super::Message;
use super::fields::{Choice, FieldView, UnitState};
use super::form::{Edit, FieldId};
use super::inherit::Inherited;
use super::protocol_tabs::ProtocolEdit;
use crate::strings;

/// The draft of one inheritable unit: what the session stores, `None` while it inherits. A value
/// equal to the inherited one is still a value the session sets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Unit<T>(Option<T>);

impl<T> Default for Unit<T> {
    fn default() -> Self {
        Self(None)
    }
}

impl<T> Unit<T> {
    /// A unit as the session stores it.
    pub const fn new(stored: Option<T>) -> Self {
        Self(stored)
    }

    pub fn set(&mut self, value: T) {
        self.0 = Some(value);
    }

    /// Takes the unit back to inheriting.
    pub fn reset(&mut self) {
        self.0 = None;
    }

    pub const fn is_set(&self) -> bool {
        self.0.is_some()
    }

    pub const fn get(&self) -> Option<&T> {
        self.0.as_ref()
    }

    /// The value the session stores for the unit.
    pub fn stored(&self) -> Option<T>
    where
        T: Clone,
    {
        self.0.clone()
    }

    /// The value the unit has: its own, else `inherited`.
    pub fn shown<'a>(&'a self, inherited: &'a T) -> &'a T {
        self.0.as_ref().unwrap_or(inherited)
    }
}

impl<T: PartialEq> PartialEq<T> for Unit<T> {
    fn eq(&self, other: &T) -> bool {
        self.0.as_ref() == Some(other)
    }
}

impl PartialEq<&str> for Unit<String> {
    fn eq(&self, other: &&str) -> bool {
        self.0.as_deref() == Some(*other)
    }
}

/// How a row states where an unset unit's value comes from: the caption `value` names, or the
/// reset button of a set unit.
pub fn state(set: bool, value: &str, source: &FieldSource) -> UnitState {
    UnitState::new(set, || strings::editor_inherited_caption(value, source))
}

/// Builds the rows of the inheritable units on a protocol tab from the form's resolution.
#[derive(Clone, Copy)]
pub struct UnitRows<'f, 'v> {
    fields: &'f FieldView<'v>,
}

impl<'f, 'v> UnitRows<'f, 'v> {
    pub fn new(fields: &'f FieldView<'v>) -> Self {
        Self { fields }
    }

    /// The resolved value and layer of one unit of `group`; a protocol that does not resolve the
    /// group gets the built-in baseline.
    pub fn inherited<S, R, T: Clone>(
        &self,
        group: Option<&Resolved<S, R>>,
        builtin: fn() -> S,
        value: fn(&S) -> &T,
        source: fn(&R) -> Source,
    ) -> Inherited<T> {
        match group {
            Some(group) => self
                .fields
                .form
                .resolution()
                .inherited(value(&group.settings), source(&group.sources)),
            None => Inherited {
                value: value(&builtin()).clone(),
                source: FieldSource::BuiltIn,
            },
        }
    }

    /// A pick list over `values`. `label_of` words a value for the list and for the caption of an
    /// inherited one.
    #[allow(clippy::too_many_arguments)]
    pub fn pick<'a, T>(
        &self,
        field: FieldId,
        label: &'static str,
        notes: &[&'static str],
        unit: &Unit<T>,
        inherited: &Inherited<T>,
        values: impl IntoIterator<Item = T>,
        label_of: fn(&T) -> String,
        edit: impl Fn(T) -> ProtocolEdit + 'a,
    ) -> Element<'a, Message>
    where
        T: Clone + PartialEq + 'a,
    {
        let options: Vec<Choice<T>> = values
            .into_iter()
            .map(|value| Choice {
                label: label_of(&value),
                value,
            })
            .collect();
        let current = unit.shown(&inherited.value).clone();
        let state = state(
            unit.is_set(),
            &label_of(&inherited.value),
            &inherited.source,
        );
        let fields = self.fields;
        fields.noted_unit_row(field, label, notes, &state, label_of(&current), move || {
            fields.choice(field, options, Some(&current), move |value| {
                Message::Edit(Edit::Protocol(edit(value)))
            })
        })
    }

    /// A text field. `empty` words an inherited empty value in the caption.
    #[allow(clippy::too_many_arguments)]
    pub fn text<'a>(
        &self,
        field: FieldId,
        label: &'static str,
        placeholder: &'static str,
        unit: &Unit<String>,
        inherited: &Inherited<String>,
        empty: &'static str,
        edit: impl Fn(String) -> ProtocolEdit + 'a,
    ) -> Element<'a, Message> {
        self.noted_text(field, label, &[], placeholder, unit, inherited, empty, edit)
    }

    /// A [`Self::text`] with `notes` inside its block, under the line.
    #[allow(clippy::too_many_arguments)]
    pub fn noted_text<'a>(
        &self,
        field: FieldId,
        label: &'static str,
        notes: &[&'static str],
        placeholder: &'static str,
        unit: &Unit<String>,
        inherited: &Inherited<String>,
        empty: &'static str,
        edit: impl Fn(String) -> ProtocolEdit + 'a,
    ) -> Element<'a, Message> {
        let value = unit.shown(&inherited.value).clone();
        let caption = if inherited.value.is_empty() {
            empty
        } else {
            &inherited.value
        };
        let state = state(unit.is_set(), caption, &inherited.source);
        let fields = self.fields;
        fields.noted_unit_row(field, label, notes, &state, value.clone(), move || {
            fields
                .input(field, placeholder, &value)
                .on_input(move |text| Message::Edit(Edit::Protocol(edit(text))))
                .into()
        })
    }

    /// A box. `show` words the state for the caption and for a locked row.
    #[allow(clippy::too_many_arguments)]
    pub fn flag<'a>(
        &self,
        field: FieldId,
        label: &'static str,
        notes: &[&'static str],
        unit: &Unit<bool>,
        inherited: &Inherited<bool>,
        show: fn(bool) -> &'static str,
        edit: impl Fn(bool) -> ProtocolEdit + 'a,
    ) -> Element<'a, Message> {
        let on = *unit.shown(&inherited.value);
        let state = state(unit.is_set(), show(inherited.value), &inherited.source);
        self.fields.noted_unit_toggle_row(
            field,
            label,
            notes,
            &state,
            show(on).to_owned(),
            on,
            move |on| Message::Edit(Edit::Protocol(edit(on))),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_unit_is_unset_until_a_value_is_set_and_a_value_equal_to_the_inherited_one_still_counts() {
        let mut unit = Unit::<bool>::default();
        assert!(!unit.is_set());
        assert_eq!(unit.stored(), None);
        assert!(!*unit.shown(&false));

        unit.set(false);

        assert!(
            unit.is_set(),
            "an explicit value equal to the inherited one"
        );
        assert_eq!(unit.stored(), Some(false));
        unit.reset();
        assert_eq!(unit.stored(), None);
    }

    #[test]
    fn a_unit_shows_its_own_value_else_the_inherited_one() {
        let mut unit = Unit::new(None);
        assert_eq!(unit.shown(&"xterm-256color".to_owned()), "xterm-256color");

        unit.set("xterm".to_owned());

        assert_eq!(unit.shown(&"xterm-256color".to_owned()), "xterm");
        assert_eq!(unit, "xterm");
        assert_eq!(Unit::new(Some(3)), 3);
    }
}
