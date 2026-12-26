//! Text typed into the number and path rows before it is applied.

use super::*;

/// A tooltip delay typed into the settings: whole milliseconds up to [`MAX_TOOLTIP_DELAY_MS`], `0`
/// showing the tip at once.
pub(super) struct TooltipDelayMs;

impl TooltipDelayMs {
    /// The milliseconds typed in `text`; `None` when it is not a number in range.
    pub(super) fn parse(text: &str) -> Option<u32> {
        text.trim()
            .parse::<u32>()
            .ok()
            .filter(|millis| *millis <= MAX_TOOLTIP_DELAY_MS)
    }
}

/// A keepalive miss limit typed into the settings: whole probes up to [`MAX_KEEPALIVE_MISS_LIMIT`],
/// `0` never ending the session.
pub(super) struct KeepaliveMissLimit;

impl KeepaliveMissLimit {
    /// The probes typed in `text`; `None` when it is not a number in range.
    pub(super) fn parse(text: &str) -> Option<u32> {
        text.trim()
            .parse::<u32>()
            .ok()
            .filter(|probes| *probes <= MAX_KEEPALIVE_MISS_LIMIT)
    }
}

/// A connect confirmation threshold typed into the settings: whole sessions up to
/// [`MAX_CONNECT_CONFIRM_ABOVE`], `0` never asking.
pub(super) struct ConnectConfirmAbove;

impl ConnectConfirmAbove {
    /// The sessions typed in `text`; `None` when it is not a number in range.
    pub(super) fn parse(text: &str) -> Option<u32> {
        text.trim()
            .parse::<u32>()
            .ok()
            .filter(|sessions| *sessions <= MAX_CONNECT_CONFIRM_ABOVE)
    }
}

/// A session history size typed into the settings: whole sessions from 1 to [`MAX_HISTORY_MAX`].
pub(super) struct HistoryMax;

impl HistoryMax {
    /// The sessions typed in `text`; `None` when it is not a number in range.
    pub(super) fn parse(text: &str) -> Option<u16> {
        text.trim()
            .parse::<u16>()
            .ok()
            .filter(|sessions| (1..=MAX_HISTORY_MAX).contains(sessions))
    }
}

/// A number typed into a Typography or Mouse & scrolling row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NumberField {
    UiFontSize,
    TerminalFontSize,
    LineHeight,
    LetterSpacing,
    ZoomMinPx,
    ZoomMaxPx,
    ZoomPercentPerNotch,
}

impl NumberField {
    pub(super) const ALL: [Self; 7] = [
        Self::UiFontSize,
        Self::TerminalFontSize,
        Self::LineHeight,
        Self::LetterSpacing,
        Self::ZoomMinPx,
        Self::ZoomMaxPx,
        Self::ZoomPercentPerNotch,
    ];

    pub(super) fn row(self) -> RowId {
        match self {
            Self::UiFontSize => RowId::UiFontSize,
            Self::TerminalFontSize => RowId::TerminalFontSize,
            Self::LineHeight => RowId::LineHeight,
            Self::LetterSpacing => RowId::LetterSpacing,
            Self::ZoomMinPx => RowId::ZoomMinPx,
            Self::ZoomMaxPx => RowId::ZoomMaxPx,
            Self::ZoomPercentPerNotch => RowId::ZoomPercentPerNotch,
        }
    }

    /// The smallest and largest value the field accepts.
    pub(super) fn range(self) -> (f32, f32) {
        match self {
            Self::UiFontSize => (MIN_UI_FONT_SIZE, MAX_UI_FONT_SIZE),
            Self::TerminalFontSize => (MIN_FONT_SIZE, MAX_FONT_SIZE),
            Self::LineHeight => (MIN_LINE_HEIGHT, MAX_LINE_HEIGHT),
            Self::LetterSpacing => (MIN_LETTER_SPACING, MAX_LETTER_SPACING),
            Self::ZoomMinPx | Self::ZoomMaxPx => (MIN_ZOOM_PX, MAX_ZOOM_PX),
            Self::ZoomPercentPerNotch => (MIN_ZOOM_PERCENT_PER_NOTCH, MAX_ZOOM_PERCENT_PER_NOTCH),
        }
    }

    /// The number typed in `text`; `None` when it is not a number in range.
    pub(super) fn parse(self, text: &str) -> Option<f32> {
        let (min, max) = self.range();
        text.trim()
            .parse::<f32>()
            .ok()
            .filter(|value| value.is_finite() && (min..=max).contains(value))
    }

    /// The value the settings hold for the field.
    pub(super) fn value(self, settings: &EffectiveSettings) -> f32 {
        match self {
            Self::UiFontSize => settings.typography.ui_font_size,
            Self::TerminalFontSize => settings.typography.terminal_font_size,
            Self::LineHeight => settings.typography.terminal_line_height,
            Self::LetterSpacing => settings.typography.terminal_letter_spacing,
            Self::ZoomMinPx => settings.mouse.zoom_min_px,
            Self::ZoomMaxPx => settings.mouse.zoom_max_px,
            Self::ZoomPercentPerNotch => settings.mouse.zoom_percent_per_notch,
        }
    }

    pub(super) fn store(self, value: f32, user: &mut UserSettings) {
        match self {
            Self::UiFontSize => user.typography.ui_font_size = value,
            Self::TerminalFontSize => user.typography.terminal_font_size = value,
            Self::LineHeight => user.typography.terminal_line_height = value,
            Self::LetterSpacing => user.typography.terminal_letter_spacing = value,
            Self::ZoomMinPx => user.mouse.zoom_min_px = value,
            Self::ZoomMaxPx => user.mouse.zoom_max_px = value,
            Self::ZoomPercentPerNotch => user.mouse.zoom_percent_per_notch = value,
        }
    }

    pub(super) fn invalid_note(self) -> &'static str {
        match self {
            Self::UiFontSize => strings::NOTE_UI_FONT_SIZE_INVALID,
            Self::TerminalFontSize => strings::NOTE_FONT_SIZE_INVALID,
            Self::LineHeight => strings::NOTE_LINE_HEIGHT_INVALID,
            Self::LetterSpacing => strings::NOTE_LETTER_SPACING_INVALID,
            Self::ZoomMinPx | Self::ZoomMaxPx => strings::NOTE_ZOOM_SIZE_INVALID,
            Self::ZoomPercentPerNotch => strings::NOTE_ZOOM_PERCENT_INVALID,
        }
    }

    pub(super) fn placeholder(self) -> &'static str {
        match self {
            Self::UiFontSize => strings::UI_FONT_SIZE_PLACEHOLDER,
            Self::TerminalFontSize | Self::ZoomMinPx | Self::ZoomMaxPx => {
                strings::FONT_SIZE_PLACEHOLDER
            }
            Self::LineHeight => strings::LINE_HEIGHT_PLACEHOLDER,
            Self::LetterSpacing => strings::LETTER_SPACING_PLACEHOLDER,
            Self::ZoomPercentPerNotch => strings::ZOOM_PERCENT_PLACEHOLDER,
        }
    }

    /// The unit shown after the field; none for the line height, a multiple.
    pub(super) fn unit(self) -> Option<&'static str> {
        match self {
            Self::LineHeight => None,
            Self::ZoomPercentPerNotch => Some(strings::ZOOM_PERCENT_UNIT),
            _ => Some(strings::UNIT_PX),
        }
    }

    /// What the field shows for `value`.
    pub(super) fn text(value: f32) -> String {
        value.to_string()
    }
}

/// The numbers being typed into the number rows, and which last submitted one was refused.
#[derive(Clone, Debug, Default)]
pub(super) struct NumberDrafts {
    pub(super) texts: [String; NumberField::ALL.len()],
    pub(super) refused: [bool; NumberField::ALL.len()],
}

impl NumberDrafts {
    pub(super) fn of(settings: &EffectiveSettings) -> Self {
        Self {
            texts: NumberField::ALL.map(|field| NumberField::text(field.value(settings))),
            refused: [false; NumberField::ALL.len()],
        }
    }

    pub(super) fn text(&self, field: NumberField) -> &str {
        &self.texts[field as usize]
    }

    pub(super) fn is_refused(&self, field: NumberField) -> bool {
        self.refused[field as usize]
    }

    pub(super) fn edit(&mut self, field: NumberField, text: String) {
        self.texts[field as usize] = text;
        self.refused[field as usize] = false;
    }

    pub(super) fn refuse(&mut self, field: NumberField) {
        self.refused[field as usize] = true;
    }
}

/// The font families the family rows offer, filled by the app from the font database.
#[derive(Clone, Debug, Default)]
pub(super) struct FontFamilies {
    pub(super) interface: Vec<String>,
    pub(super) terminal: Vec<String>,
}

impl FontFamilies {
    /// The choices of a family row: the default first, then `installed`, then `current` when it
    /// is not installed any more so a family saved earlier stays visible and selectable.
    pub(super) fn choices(installed: &[String], current: &str) -> Vec<PickerChoice<String>> {
        let choice = |family: &str| PickerChoice {
            value: family.to_owned(),
            label: strings::font_family_label(family),
        };
        let mut choices = vec![choice("")];
        choices.extend(installed.iter().map(|family| choice(family)));
        if !current.is_empty() && !installed.iter().any(|family| family == current) {
            choices.push(choice(current));
        }
        choices
    }
}

/// A script library folder typed into the settings: empty or the word "Default" restores
/// `<data dir>/scripts`, anything else is saved as typed (a relative one is reported by the
/// settings issues line and not used).
pub(super) struct ScriptLibraryDraft;

impl ScriptLibraryDraft {
    pub(super) fn parse(text: &str) -> Option<PathBuf> {
        let text = text.trim();
        (!text.is_empty() && !text.eq_ignore_ascii_case(strings::SCRIPT_LIBRARY_DEFAULT))
            .then(|| PathBuf::from(text))
    }
}

/// A session log retention typed into the settings: empty or `0` is off, else a whole number of
/// days up to [`MAX_SESSION_LOG_RETENTION_DAYS`].
pub(super) struct RetentionDays;

impl RetentionDays {
    /// The days typed in `text`; `None` when it is not a number in range.
    pub(super) fn parse(text: &str) -> Option<Option<u16>> {
        let text = text.trim();
        if text.is_empty() {
            return Some(None);
        }
        match text.parse::<u16>().ok()? {
            0 => Some(None),
            days if days <= MAX_SESSION_LOG_RETENTION_DAYS => Some(Some(days)),
            _ => None,
        }
    }

    /// What the field shows for `days`: nothing when off.
    pub(super) fn text(days: Option<u16>) -> String {
        days.map(|days| days.to_string()).unwrap_or_default()
    }
}

/// A number typed into a settings field, and whether the last submitted one was refused.
#[derive(Clone, Debug, Default)]
pub(super) struct DraftField {
    pub(super) text: String,
    pub(super) invalid: bool,
}

impl DraftField {
    pub(super) fn new(text: String) -> Self {
        Self {
            text,
            invalid: false,
        }
    }

    /// Shows `text` again, as after the file was read.
    pub(super) fn reset(&mut self, text: String) {
        *self = Self::new(text);
    }

    pub(super) fn edit(&mut self, text: String) {
        self.text = text;
        self.invalid = false;
    }

    /// The value `parse` reads from the text; `None` marks the draft refused.
    pub(super) fn submit<T>(&mut self, parse: impl FnOnce(&str) -> Option<T>) -> Option<T> {
        let value = parse(&self.text);
        self.invalid = value.is_none();
        value
    }

    /// The field with its unit and Apply button.
    pub(super) fn view<'a>(
        &'a self,
        placeholder: &'static str,
        unit: &'static str,
        on_input: impl Fn(String) -> Message + 'a,
        on_submit: Message,
    ) -> Element<'a, Message> {
        row![
            style::text_field(placeholder, &self.text)
                .on_input(on_input)
                .on_submit(on_submit.clone())
                .width(Length::Fixed(100.0)),
            text(unit),
            ButtonKind::Secondary
                .button(strings::BUTTON_APPLY)
                .on_press(on_submit),
        ]
        .spacing(8)
        .align_y(iced::Alignment::Center)
        .into()
    }
}
