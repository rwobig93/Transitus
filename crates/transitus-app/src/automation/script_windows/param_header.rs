//! The header line of a parameter card, shared by the Properties window and the Script
//! parameters section of the session editor: `name | type, required | Display name`.

use iced::widget::{row, text};
use iced::{Element, Font, Length};
use transitus_script::api::FormField;

use crate::strings;
use crate::style;

/// What the header of one parameter says.
pub struct ParamHeader<'a> {
    name: &'a str,
    kind: &'static str,
    required: bool,
    /// The display name; left out when it is the name.
    label: Option<&'a str>,
}

impl<'a> ParamHeader<'a> {
    pub fn new(name: &'a str, kind: &'static str, required: bool, label: Option<&'a str>) -> Self {
        Self {
            name,
            kind,
            required,
            label: label.filter(|label| *label != name),
        }
    }

    pub fn of(field: &'a FormField) -> Self {
        Self::new(
            &field.name,
            strings::script_props_kind(field.field_type),
            field.required == Some(true),
            field.label.as_deref(),
        )
    }

    /// The type with whether the parameter is required.
    fn kind_text(&self) -> String {
        let required = if self.required {
            strings::SCRIPT_PROPS_REQUIRED
        } else {
            strings::SCRIPT_PROPS_OPTIONAL
        };
        format!("{}, {required}", self.kind)
    }

    /// The parts of the line in order, without the separators.
    #[cfg(test)]
    pub fn parts(&self) -> Vec<String> {
        let mut parts = vec![self.name.to_owned(), self.kind_text()];
        parts.extend(self.label.map(str::to_owned));
        parts
    }

    /// The line: the parts joined by a muted separator; a long display name wraps.
    pub fn view<M: 'a>(&self) -> Element<'a, M> {
        let separator = || {
            text(strings::SCRIPT_PROPS_SEPARATOR)
                .size(style::TEXT_BASE)
                .style(crate::theme::secondary_text)
        };
        let mut line = row![
            text(self.name).size(style::TEXT_BASE).font(Font::MONOSPACE),
            separator(),
            text(self.kind_text())
                .size(style::TEXT_BASE)
                .style(crate::theme::secondary_text),
        ]
        .spacing(style::SPACE_SM);
        if let Some(label) = self.label {
            line = line.push(separator()).push(
                text(label)
                    .size(style::TEXT_BASE)
                    .width(Length::Fill)
                    .wrapping(text::Wrapping::WordOrGlyph),
            );
        }
        line.into()
    }
}

#[cfg(test)]
mod tests {
    use transitus_script::api::FormFieldType;

    use super::*;

    fn field(label: Option<&str>, required: bool) -> FormField {
        FormField {
            name: "folder".to_owned(),
            field_type: FormFieldType::String,
            label: label.map(str::to_owned),
            description: None,
            default: None,
            required: Some(required),
            choices: None,
            min: None,
            max: None,
            pattern: None,
            max_length: None,
            multiline: None,
        }
    }

    #[test]
    fn the_parts_are_name_type_and_display_name_in_order() {
        let field = field(Some("Backup folder"), true);

        assert_eq!(
            ParamHeader::of(&field).parts(),
            ["folder", "text, required", "Backup folder"]
        );
    }

    #[test]
    fn a_missing_or_repeated_display_name_leaves_no_part() {
        for label in [None, Some("folder")] {
            let field = field(label, false);

            assert_eq!(
                ParamHeader::of(&field).parts(),
                ["folder", "text, optional"]
            );
        }
    }
}
