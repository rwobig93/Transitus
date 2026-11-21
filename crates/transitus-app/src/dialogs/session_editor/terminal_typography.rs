//! The Typography group of the General tab: the terminal font family, size, line height, letter
//! spacing and the two bold options of a session or protocol profile, for the protocols that have
//! a terminal.
//!
//! Every value is an inheritable unit like the rest of the Terminal group: an unset one shows what
//! it resolves to (a profile, Settings > Appearance or the built-in value) and says where that
//! comes from, and "Reset to inherited" unsets it. The three numbers are held as typed, so text
//! that is no number in range is shown and flagged rather than lost.

use iced::Element;
use iced::widget::column;
use transitus_core::model::{FontFamily, InheritUnit, TerminalSettings, TypographyGroupSettings};
use transitus_core::settings::{
    MAX_FONT_SIZE, MAX_LETTER_SPACING, MAX_LINE_HEIGHT, MIN_FONT_SIZE, MIN_LETTER_SPACING,
    MIN_LINE_HEIGHT,
};

use super::Message;
use super::fields::{Choice, FieldView, ROW_GAP, UnitState};
use super::form::{Edit, ErrorKind, FieldId, FieldPolicy, FormError};
use super::inherit::Inherited;
use super::store::EditorContext;
use super::terminal::{TerminalEdit, input_row};
use super::unit::UnitRows;
use crate::strings;

/// One of the three typography units that are typed as a number.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TypographyNumber {
    FontSize,
    LineHeight,
    LetterSpacing,
}

impl TypographyNumber {
    const ALL: [Self; 3] = [Self::FontSize, Self::LineHeight, Self::LetterSpacing];

    pub const fn field(self) -> FieldId {
        match self {
            Self::FontSize => FieldId::TerminalFontSize,
            Self::LineHeight => FieldId::TerminalLineHeight,
            Self::LetterSpacing => FieldId::TerminalLetterSpacing,
        }
    }

    /// The number a typography `field` is typed as; `None` for the other fields.
    pub const fn of(field: FieldId) -> Option<Self> {
        match field {
            FieldId::TerminalFontSize => Some(Self::FontSize),
            FieldId::TerminalLineHeight => Some(Self::LineHeight),
            FieldId::TerminalLetterSpacing => Some(Self::LetterSpacing),
            _ => None,
        }
    }

    pub const fn error(self) -> ErrorKind {
        match self {
            Self::FontSize => ErrorKind::FontSizeInvalid,
            Self::LineHeight => ErrorKind::LineHeightInvalid,
            Self::LetterSpacing => ErrorKind::LetterSpacingInvalid,
        }
    }

    const fn range(self) -> (f32, f32) {
        match self {
            Self::FontSize => (MIN_FONT_SIZE, MAX_FONT_SIZE),
            Self::LineHeight => (MIN_LINE_HEIGHT, MAX_LINE_HEIGHT),
            Self::LetterSpacing => (MIN_LETTER_SPACING, MAX_LETTER_SPACING),
        }
    }

    /// The number typed in `text`; `None` when it is not a number in range.
    fn parse(self, text: &str) -> Option<f32> {
        let (min, max) = self.range();
        text.trim()
            .parse::<f32>()
            .ok()
            .filter(|value| value.is_finite() && (min..=max).contains(value))
    }

    fn stored(self, settings: &TerminalSettings) -> Option<f32> {
        match self {
            Self::FontSize => settings.font_size,
            Self::LineHeight => settings.line_height,
            Self::LetterSpacing => settings.letter_spacing,
        }
    }

    fn store(self, settings: &mut TerminalSettings, value: Option<f32>) {
        match self {
            Self::FontSize => settings.font_size = value,
            Self::LineHeight => settings.line_height = value,
            Self::LetterSpacing => settings.letter_spacing = value,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::FontSize => strings::EDITOR_LABEL_FONT_SIZE,
            Self::LineHeight => strings::EDITOR_LABEL_LINE_HEIGHT,
            Self::LetterSpacing => strings::EDITOR_LABEL_LETTER_SPACING,
        }
    }

    fn note(self) -> &'static str {
        match self {
            Self::FontSize => strings::EDITOR_NOTE_FONT_SIZE,
            Self::LineHeight => strings::EDITOR_NOTE_LINE_HEIGHT,
            Self::LetterSpacing => strings::EDITOR_NOTE_LETTER_SPACING,
        }
    }

    fn placeholder(self) -> &'static str {
        match self {
            Self::FontSize => strings::FONT_SIZE_PLACEHOLDER,
            Self::LineHeight => strings::LINE_HEIGHT_PLACEHOLDER,
            Self::LetterSpacing => strings::LETTER_SPACING_PLACEHOLDER,
        }
    }

    fn edit(self, text: String) -> TerminalEdit {
        match self {
            Self::FontSize => TerminalEdit::FontSize(text),
            Self::LineHeight => TerminalEdit::LineHeight(text),
            Self::LetterSpacing => TerminalEdit::LetterSpacing(text),
        }
    }
}

/// The numbers of a session's typography as typed; `None` inherits.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct TypographyDraft {
    typed: [Option<String>; 3],
}

impl TypographyDraft {
    /// The draft of `settings`, whose numbers it reads back as text.
    pub fn of(settings: &TerminalSettings) -> Self {
        Self {
            typed: TypographyNumber::ALL
                .map(|number| number.stored(settings).map(|value| value.to_string())),
        }
    }

    /// The number as typed; `None` while the unit inherits.
    pub fn text(&self, number: TypographyNumber) -> Option<&str> {
        self.typed[number as usize].as_deref()
    }

    pub fn set_text(&mut self, number: TypographyNumber, text: String) {
        self.typed[number as usize] = Some(text);
    }

    pub fn reset(&mut self, number: TypographyNumber) {
        self.typed[number as usize] = None;
    }

    /// Takes the unit of `from`, for a bulk edit that copies a field's draft over.
    pub fn copy(&mut self, number: TypographyNumber, from: &Self) {
        self.typed[number as usize].clone_from(&from.typed[number as usize]);
    }

    /// The value the typed text asks for: `Ok(None)` while the unit inherits, `Err` for text that
    /// is no number in range (an empty text included).
    fn value(&self, number: TypographyNumber) -> Result<Option<f32>, ()> {
        self.text(number)
            .map_or(Ok(None), |text| number.parse(text).map(Some).ok_or(()))
    }

    /// What is wrong with the draft; a locked unit is skipped, as it is not written.
    pub fn validate(&self, policy: &FieldPolicy) -> Vec<FormError> {
        TypographyNumber::ALL
            .into_iter()
            .filter(|number| policy.allows(number.field()) && self.value(*number).is_err())
            .map(|number| FormError::new(number.field(), number.error()))
            .collect()
    }

    /// Writes the numbers into `stored`; a locked one keeps its stored value, and so does one
    /// whose text is no number, as validation reports it.
    pub fn apply(&self, stored: &mut TerminalSettings, policy: &FieldPolicy) {
        for number in TypographyNumber::ALL {
            if policy.allows(number.field())
                && let Ok(value) = self.value(number)
            {
                number.store(stored, value);
            }
        }
    }
}

pub fn view<'a>(fields: &FieldView<'_>, context: &EditorContext) -> Element<'a, Message> {
    let terminal = &fields.form.general().terminal;
    let settings = terminal.settings();
    let resolution = fields.form.resolution();
    let units = UnitRows::new(fields);
    let group = resolution.effective().typography.as_ref();
    let mark = fields.mark();
    let family = units.inherited(
        group,
        TypographyGroupSettings::builtin,
        |s| &s.font_family,
        |r| r.font_family,
    );
    let typed = terminal.typography();
    let rows = column![
        family_row(fields, context, &settings.font_family, family),
        number_row(
            fields,
            TypographyNumber::FontSize,
            typed.text(TypographyNumber::FontSize),
            units.inherited(
                group,
                TypographyGroupSettings::builtin,
                |s| &s.font_size,
                |r| r.font_size,
            ),
        ),
        number_row(
            fields,
            TypographyNumber::LineHeight,
            typed.text(TypographyNumber::LineHeight),
            units.inherited(
                group,
                TypographyGroupSettings::builtin,
                |s| &s.line_height,
                |r| r.line_height,
            ),
        ),
        number_row(
            fields,
            TypographyNumber::LetterSpacing,
            typed.text(TypographyNumber::LetterSpacing),
            units.inherited(
                group,
                TypographyGroupSettings::builtin,
                |s| &s.letter_spacing,
                |r| r.letter_spacing,
            ),
        ),
        input_row(
            fields,
            FieldId::TerminalBoldIsBright,
            strings::EDITOR_LABEL_BOLD_IS_BRIGHT,
            &[strings::EDITOR_NOTE_BOLD_IS_BRIGHT],
            settings.bold_is_bright,
            units.inherited(
                group,
                TypographyGroupSettings::builtin,
                |s| &s.bold_is_bright,
                |r| r.bold_is_bright,
            ),
            TerminalEdit::BoldIsBright,
        ),
        input_row(
            fields,
            FieldId::TerminalBoldWeight,
            strings::EDITOR_LABEL_BOLD_WEIGHT,
            &[strings::EDITOR_NOTE_BOLD_WEIGHT],
            settings.bold_uses_bold_weight,
            units.inherited(
                group,
                TypographyGroupSettings::builtin,
                |s| &s.bold_uses_bold_weight,
                |r| r.bold_uses_bold_weight,
            ),
            TerminalEdit::BoldWeight,
        ),
    ]
    .spacing(ROW_GAP);
    fields.headed(mark, strings::EDITOR_GROUP_TYPOGRAPHY, rows.into())
}

/// The font family choices: the installed monospace families, the family the row shows when it
/// is not installed (a family saved earlier stays visible) and, while nothing sets a family, the
/// bundled default the row shows.
fn family_options(installed: &[String], shown: &FontFamily) -> Vec<Choice<FontFamily>> {
    let option = |family: FontFamily| Choice {
        label: strings::font_family_label(family.as_str()),
        value: family,
    };
    let mut options = Vec::with_capacity(installed.len() + 2);
    if shown.is_unset() {
        options.push(option(FontFamily::default()));
    }
    options.extend(
        installed
            .iter()
            .map(|family| option(FontFamily::new(family))),
    );
    if !shown.is_unset() && !installed.iter().any(|family| family == shown.as_str()) {
        options.push(option(shown.clone()));
    }
    options
}

/// The font family row: a pick list showing what the unit resolves to until it is set.
fn family_row<'a>(
    fields: &FieldView<'_>,
    context: &EditorContext,
    unit: &FontFamily,
    inherited: Inherited<FontFamily>,
) -> Element<'a, Message> {
    let field = FieldId::TerminalFontFamily;
    let current = if unit.is_unset() {
        inherited.value.clone()
    } else {
        unit.clone()
    };
    let state = UnitState::new(!unit.is_unset(), || {
        strings::editor_inherited_caption(
            &strings::font_family_label(inherited.value.as_str()),
            &inherited.source,
        )
    });
    let options = family_options(&context.font_families, &current);
    let shown = strings::font_family_label(current.as_str());
    fields.noted_unit_row(
        field,
        strings::EDITOR_LABEL_FONT_FAMILY,
        &[strings::EDITOR_NOTE_FONT_FAMILY],
        &state,
        shown,
        move || {
            fields.choice(field, options, Some(&current), |family| {
                Message::Edit(Edit::Terminal(TerminalEdit::FontFamily(family)))
            })
        },
    )
}

/// A number row: a text field showing what the unit resolves to until it is set. The text stays
/// as typed, so a draft that is no number in range is flagged by its error line.
fn number_row<'a>(
    fields: &FieldView<'_>,
    number: TypographyNumber,
    unit: Option<&str>,
    inherited: Inherited<f32>,
) -> Element<'a, Message> {
    let field = number.field();
    let inherited_text = inherited.value.to_string();
    let shown = unit.map_or_else(|| inherited_text.clone(), str::to_owned);
    let state = UnitState::new(unit.is_some(), || {
        strings::editor_inherited_caption(&inherited_text, &inherited.source)
    });
    fields.noted_unit_row(
        field,
        number.label(),
        &[number.note()],
        &state,
        shown.clone(),
        move || {
            fields
                .input(field, number.placeholder(), &shown)
                .on_input(move |text| Message::Edit(Edit::Terminal(number.edit(text))))
                .into()
        },
    )
}
