//! The terminal rows of the General tab, for the protocols that have a terminal (SSH, Telnet,
//! serial and local shells): the color and highlight profile in the Appearance section, and in the
//! Terminal section the keepalive and key mapping profile, whether the session is logged and how its terminal
//! takes input.
//!
//! [`TerminalForm`] is the draft of `Session::terminal`. Every choice but whether scripts may read
//! the tab (the session's own, never inherited) is an inheritable unit: a unit that is not set
//! (`None`, or logging `Inherit`) takes the value of the profile the session inherits from, a set
//! one overrides it, and "Reset to inherited" unsets it. A profile unit can
//! also be set to "No profile", which is not the same as inheriting. A locked logging choice
//! (the administrator manages the session logging default) is never written. The scrollback is
//! held as typed, so text that is no number is shown and flagged rather than lost. An RDP or VNC
//! session neither shows nor changes these values.

use iced::Element;
use iced::widget::column;
use transitus_core::model::{
    ColorProfileId, FontFamily, HighlightProfileId, InheritUnit, KeepaliveProfileId,
    KeyMappingProfileId, ProfileChoice, SCROLLBACK_MAX_LINES, Session, SessionLogging,
    TerminalGroupSettings, TerminalSettings, WordDelimiters,
};
use transitus_core::profiles::protocol::FieldSource;

use super::Message;
use super::fields::{Choice, FieldView, ROW_GAP, UnitState, note};
use super::form::{Edit, ErrorKind, FieldId, FieldPolicy, FormError};
use super::inherit::Inherited;
use super::profiles::{ProfileInfo, unit_options};
use super::protocol_tabs::ProtocolKind;
use super::store::EditorContext;
use super::terminal_typography::{TypographyDraft, TypographyNumber};
use super::unit::UnitRows;
use crate::strings;

/// One edit of the terminal choices. `None` unsets the unit, so it inherits.
#[derive(Clone, Debug, PartialEq)]
pub enum TerminalEdit {
    ColorProfile(Option<ProfileChoice<ColorProfileId>>),
    HighlightProfile(Option<ProfileChoice<HighlightProfileId>>),
    KeepaliveProfile(Option<ProfileChoice<KeepaliveProfileId>>),
    KeyMappingProfile(Option<ProfileChoice<KeyMappingProfileId>>),
    Logging(SessionLogging),
    CopyOnSelect(Option<bool>),
    ConfirmMultilinePaste(Option<bool>),
    AlternateScroll(Option<bool>),
    /// The word delimiters as typed; a blank text is stored as unset, so it inherits.
    WordDelimiters(String),
    CursorBlink(Option<bool>),
    TextBlink(Option<bool>),
    /// The scrollback lines as typed; kept even while it is not a number.
    Scrollback(String),
    /// The font family; an empty one is no family, so the unit inherits.
    FontFamily(FontFamily),
    /// The font size as typed; kept even while it is not a number.
    FontSize(String),
    /// The line height as typed; kept even while it is not a number.
    LineHeight(String),
    /// The letter spacing as typed; kept even while it is not a number.
    LetterSpacing(String),
    BoldIsBright(Option<bool>),
    BoldWeight(Option<bool>),
    /// Whether scripts may read the tab; not a unit, so it never inherits.
    ScriptsMayRead(bool),
}

impl TerminalEdit {
    pub fn field(&self) -> FieldId {
        match self {
            Self::ColorProfile(_) => FieldId::TerminalColor,
            Self::HighlightProfile(_) => FieldId::TerminalHighlight,
            Self::KeepaliveProfile(_) => FieldId::TerminalKeepalive,
            Self::KeyMappingProfile(_) => FieldId::TerminalKeyMapping,
            Self::Logging(_) => FieldId::SessionLogging,
            Self::CopyOnSelect(_) => FieldId::TerminalCopyOnSelect,
            Self::ConfirmMultilinePaste(_) => FieldId::TerminalConfirmPaste,
            Self::AlternateScroll(_) => FieldId::TerminalAlternateScroll,
            Self::WordDelimiters(_) => FieldId::TerminalWordDelimiters,
            Self::CursorBlink(_) => FieldId::TerminalCursorBlink,
            Self::TextBlink(_) => FieldId::TerminalTextBlink,
            Self::Scrollback(_) => FieldId::TerminalScrollback,
            Self::FontFamily(_) => FieldId::TerminalFontFamily,
            Self::FontSize(_) => FieldId::TerminalFontSize,
            Self::LineHeight(_) => FieldId::TerminalLineHeight,
            Self::LetterSpacing(_) => FieldId::TerminalLetterSpacing,
            Self::BoldIsBright(_) => FieldId::TerminalBoldIsBright,
            Self::BoldWeight(_) => FieldId::TerminalBoldWeight,
            Self::ScriptsMayRead(_) => FieldId::TerminalScriptsRead,
        }
    }
}

/// The draft of a session's terminal settings.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct TerminalForm {
    /// Every unit but the scrollback lines, the word delimiters and the typography numbers, which
    /// `scrollback`, `word_delimiters` and `typography` hold.
    settings: TerminalSettings,
    /// The font size, line height and letter spacing as typed.
    typography: TypographyDraft,
    /// The scrollback lines as typed, parsed when validated and saved; `None` inherits.
    scrollback: Option<String>,
    /// The scrollback lines as stored when the form opened: a value held as stored is not a
    /// change, so one above the administrator's cap does not block saving other edits.
    stored_scrollback: Option<String>,
    /// The word delimiters as typed; `None` inherits, and so does a blank text once saved.
    word_delimiters: Option<String>,
}

impl TerminalForm {
    pub fn from_session(session: &Session) -> Self {
        let scrollback = session
            .terminal
            .scrollback_lines
            .map(|lines| lines.to_string());
        let delimiters = &session.terminal.word_delimiters;
        Self {
            settings: TerminalSettings {
                scrollback_lines: None,
                word_delimiters: WordDelimiters::default(),
                font_size: None,
                line_height: None,
                letter_spacing: None,
                ..session.terminal.clone()
            },
            typography: TypographyDraft::of(&session.terminal),
            stored_scrollback: scrollback.clone(),
            scrollback,
            word_delimiters: (!delimiters.is_unset()).then(|| delimiters.as_str().to_owned()),
        }
    }

    /// The choices of a new session, except the one that keeps a session's output from scripts,
    /// which is a privacy choice and stays.
    pub fn restarted(&self) -> Self {
        let mut form = Self::default();
        form.settings.scripts_read_blocked = self.settings.scripts_read_blocked;
        form
    }

    /// Whether sessions of `kind` have a terminal and so these choices.
    pub const fn applies_to(kind: ProtocolKind) -> bool {
        matches!(
            kind,
            ProtocolKind::Ssh
                | ProtocolKind::Telnet
                | ProtocolKind::Serial
                | ProtocolKind::LocalShell
        )
    }

    /// Whether sessions of `kind` have the keepalive choice: a local shell has nothing to keep
    /// alive.
    pub const fn has_keepalive(kind: ProtocolKind) -> bool {
        Self::applies_to(kind) && !matches!(kind, ProtocolKind::LocalShell)
    }

    /// Whether sessions of `kind` have the word delimiters choice: serial and local shell
    /// terminals keep a fixed set.
    pub const fn has_word_delimiters(kind: ProtocolKind) -> bool {
        matches!(kind, ProtocolKind::Ssh | ProtocolKind::Telnet)
    }

    /// The draft's units; its `scrollback_lines`, `word_delimiters`, `font_size`, `line_height`
    /// and `letter_spacing` are always unset, see [`Self::scrollback`], [`Self::word_delimiters`]
    /// and [`Self::typography`].
    pub fn settings(&self) -> &TerminalSettings {
        &self.settings
    }

    /// The typography numbers as typed.
    pub fn typography(&self) -> &TypographyDraft {
        &self.typography
    }

    /// The scrollback lines as typed; `None` while the unit inherits.
    pub fn scrollback(&self) -> Option<&str> {
        self.scrollback.as_deref()
    }

    /// The word delimiters as typed; `None` while the unit inherits.
    pub fn word_delimiters(&self) -> Option<&str> {
        self.word_delimiters.as_deref()
    }

    /// The lines the typed text asks for: `Ok(None)` while the unit inherits, `Err` for text
    /// that is no number from 0 to the maximum (an empty text included).
    fn scrollback_lines(&self) -> Result<Option<u32>, ()> {
        self.scrollback.as_deref().map_or(Ok(None), |text| {
            text.trim()
                .parse::<u32>()
                .ok()
                .filter(|lines| *lines <= SCROLLBACK_MAX_LINES)
                .map(Some)
                .ok_or(())
        })
    }

    /// Whether the typed `lines` are more than the administrator allows and not the value the
    /// form opened with.
    fn above_cap(&self, lines: u32, policy: &FieldPolicy) -> bool {
        policy.scrollback_cap().is_some_and(|cap| lines > cap)
            && self.scrollback != self.stored_scrollback
    }

    /// Takes the draft of `field` from `from` when this form owns it, for a bulk edit that copies
    /// a field's draft over.
    pub fn copy_field(&mut self, field: FieldId, from: &Self) -> bool {
        let settings = &from.settings;
        let edit = match field {
            FieldId::TerminalColor => TerminalEdit::ColorProfile(settings.color_profile),
            FieldId::TerminalHighlight => {
                TerminalEdit::HighlightProfile(settings.highlight_profile)
            }
            FieldId::TerminalKeepalive => {
                TerminalEdit::KeepaliveProfile(settings.keepalive_profile)
            }
            FieldId::TerminalKeyMapping => {
                TerminalEdit::KeyMappingProfile(settings.key_mapping_profile)
            }
            FieldId::SessionLogging => TerminalEdit::Logging(settings.logging),
            FieldId::TerminalCursorBlink => TerminalEdit::CursorBlink(settings.cursor_blink),
            FieldId::TerminalTextBlink => TerminalEdit::TextBlink(settings.text_blink),
            FieldId::TerminalFontFamily => TerminalEdit::FontFamily(settings.font_family.clone()),
            FieldId::TerminalBoldIsBright => TerminalEdit::BoldIsBright(settings.bold_is_bright),
            FieldId::TerminalBoldWeight => TerminalEdit::BoldWeight(settings.bold_uses_bold_weight),
            FieldId::TerminalScriptsRead => {
                TerminalEdit::ScriptsMayRead(!settings.scripts_read_blocked)
            }
            FieldId::TerminalScrollback => {
                self.scrollback.clone_from(&from.scrollback);
                return true;
            }
            FieldId::TerminalFontSize
            | FieldId::TerminalLineHeight
            | FieldId::TerminalLetterSpacing => {
                if let Some(number) = TypographyNumber::of(field) {
                    self.typography.copy(number, &from.typography);
                }
                return true;
            }
            _ => return false,
        };
        self.edit(edit);
        true
    }

    pub fn edit(&mut self, edit: TerminalEdit) {
        match edit {
            TerminalEdit::ColorProfile(id) => self.settings.color_profile = id,
            TerminalEdit::HighlightProfile(id) => self.settings.highlight_profile = id,
            TerminalEdit::KeepaliveProfile(id) => self.settings.keepalive_profile = id,
            TerminalEdit::KeyMappingProfile(id) => self.settings.key_mapping_profile = id,
            TerminalEdit::Logging(logging) => self.settings.logging = logging,
            TerminalEdit::CopyOnSelect(on) => self.settings.copy_on_select = on,
            TerminalEdit::ConfirmMultilinePaste(on) => self.settings.confirm_multiline_paste = on,
            TerminalEdit::AlternateScroll(on) => self.settings.alternate_scroll = on,
            TerminalEdit::WordDelimiters(text) => self.word_delimiters = Some(text),
            TerminalEdit::CursorBlink(on) => self.settings.cursor_blink = on,
            TerminalEdit::TextBlink(on) => self.settings.text_blink = on,
            TerminalEdit::Scrollback(text) => self.scrollback = Some(text),
            TerminalEdit::FontFamily(family) => self.settings.font_family = family,
            TerminalEdit::FontSize(text) => {
                self.typography.set_text(TypographyNumber::FontSize, text)
            }
            TerminalEdit::LineHeight(text) => {
                self.typography.set_text(TypographyNumber::LineHeight, text);
            }
            TerminalEdit::LetterSpacing(text) => {
                self.typography
                    .set_text(TypographyNumber::LetterSpacing, text);
            }
            TerminalEdit::BoldIsBright(on) => self.settings.bold_is_bright = on,
            TerminalEdit::BoldWeight(on) => self.settings.bold_uses_bold_weight = on,
            TerminalEdit::ScriptsMayRead(may) => self.settings.scripts_read_blocked = !may,
        }
    }

    /// Unsets the unit of `field`, so it inherits; a field that is no terminal unit is left
    /// alone.
    pub fn reset(&mut self, field: FieldId) {
        let edit = match field {
            FieldId::TerminalColor => TerminalEdit::ColorProfile(None),
            FieldId::TerminalHighlight => TerminalEdit::HighlightProfile(None),
            FieldId::TerminalKeepalive => TerminalEdit::KeepaliveProfile(None),
            FieldId::TerminalKeyMapping => TerminalEdit::KeyMappingProfile(None),
            FieldId::SessionLogging => TerminalEdit::Logging(SessionLogging::Inherit),
            FieldId::TerminalCopyOnSelect => TerminalEdit::CopyOnSelect(None),
            FieldId::TerminalConfirmPaste => TerminalEdit::ConfirmMultilinePaste(None),
            FieldId::TerminalAlternateScroll => TerminalEdit::AlternateScroll(None),
            FieldId::TerminalCursorBlink => TerminalEdit::CursorBlink(None),
            FieldId::TerminalTextBlink => TerminalEdit::TextBlink(None),
            FieldId::TerminalFontFamily => TerminalEdit::FontFamily(FontFamily::default()),
            FieldId::TerminalBoldIsBright => TerminalEdit::BoldIsBright(None),
            FieldId::TerminalBoldWeight => TerminalEdit::BoldWeight(None),
            FieldId::TerminalFontSize
            | FieldId::TerminalLineHeight
            | FieldId::TerminalLetterSpacing => {
                if let Some(number) = TypographyNumber::of(field) {
                    self.typography.reset(number);
                }
                return;
            }
            FieldId::TerminalScrollback => {
                self.scrollback = None;
                return;
            }
            FieldId::TerminalWordDelimiters => {
                self.word_delimiters = None;
                return;
            }
            _ => return,
        };
        self.edit(edit);
    }

    /// What is wrong with the draft; a locked unit is skipped, as it is not written.
    pub fn validate(&self, kind: ProtocolKind, policy: &FieldPolicy) -> Vec<FormError> {
        let mut errors = Vec::new();
        if Self::applies_to(kind) && policy.allows(FieldId::TerminalScrollback) {
            match self.scrollback_lines() {
                Err(()) => errors.push(FormError::new(
                    FieldId::TerminalScrollback,
                    ErrorKind::ScrollbackInvalid,
                )),
                Ok(Some(lines)) if self.above_cap(lines, policy) => errors.push(FormError::new(
                    FieldId::TerminalScrollback,
                    ErrorKind::ScrollbackAboveCap,
                )),
                Ok(_) => {}
            }
        }
        if Self::applies_to(kind) {
            errors.extend(self.typography.validate(policy));
        }
        errors
    }

    /// Writes the editable choices into `session`; nothing for a protocol without a terminal,
    /// and a locked choice keeps its stored value.
    pub fn apply(&self, session: &mut Session, kind: ProtocolKind, policy: &FieldPolicy) {
        if !Self::applies_to(kind) {
            return;
        }
        let stored = &mut session.terminal;
        if policy.allows(FieldId::TerminalColor) {
            stored.color_profile = self.settings.color_profile;
        }
        if policy.allows(FieldId::TerminalHighlight) {
            stored.highlight_profile = self.settings.highlight_profile;
        }
        if policy.allows(FieldId::TerminalKeepalive) {
            stored.keepalive_profile = self.settings.keepalive_profile;
        }
        if policy.allows(FieldId::TerminalKeyMapping) {
            stored.key_mapping_profile = self.settings.key_mapping_profile;
        }
        if policy.allows(FieldId::SessionLogging) {
            stored.logging = self.settings.logging;
        }
        if policy.allows(FieldId::TerminalCopyOnSelect) {
            stored.copy_on_select = self.settings.copy_on_select;
        }
        if policy.allows(FieldId::TerminalConfirmPaste) {
            stored.confirm_multiline_paste = self.settings.confirm_multiline_paste;
        }
        if policy.allows(FieldId::TerminalAlternateScroll) {
            stored.alternate_scroll = self.settings.alternate_scroll;
        }
        if policy.allows(FieldId::TerminalCursorBlink) {
            stored.cursor_blink = self.settings.cursor_blink;
        }
        if policy.allows(FieldId::TerminalTextBlink) {
            stored.text_blink = self.settings.text_blink;
        }
        if policy.allows(FieldId::TerminalScriptsRead) {
            stored.scripts_read_blocked = self.settings.scripts_read_blocked;
        }
        if policy.allows(FieldId::TerminalFontFamily) {
            stored.font_family.clone_from(&self.settings.font_family);
        }
        if policy.allows(FieldId::TerminalBoldIsBright) {
            stored.bold_is_bright = self.settings.bold_is_bright;
        }
        if policy.allows(FieldId::TerminalBoldWeight) {
            stored.bold_uses_bold_weight = self.settings.bold_uses_bold_weight;
        }
        self.typography.apply(stored, policy);
        if Self::has_word_delimiters(kind) && policy.allows(FieldId::TerminalWordDelimiters) {
            stored.word_delimiters =
                WordDelimiters::new(self.word_delimiters.clone().unwrap_or_default());
        }
        // A text that is no number is skipped, as validation reports it.
        if policy.allows(FieldId::TerminalScrollback)
            && let Ok(lines) = self.scrollback_lines()
        {
            stored.scrollback_lines = lines;
        }
    }
}

/// The two logging choices of a session, profile or bulk edit; leaving the choice to what it
/// inherits is the reset button.
fn logging_options() -> Vec<Choice<SessionLogging>> {
    [SessionLogging::Off, SessionLogging::On]
        .map(|value| Choice {
            value,
            label: strings::session_logging_label(value).to_owned(),
        })
        .to_vec()
}

/// The color and highlight profile rows of the Appearance section.
pub fn appearance_rows<'a>(
    fields: &FieldView<'_>,
    context: &EditorContext,
) -> Element<'a, Message> {
    let settings = fields.form.general().terminal.settings();
    let resolution = fields.form.resolution();
    column![
        ProfileRow {
            field: FieldId::TerminalColor,
            label: strings::EDITOR_LABEL_COLOR_PROFILE,
            profiles: &context.color_profiles,
            unit: settings.color_profile,
            inherited: resolution.color(),
            edit: TerminalEdit::ColorProfile,
        }
        .view(fields),
        ProfileRow {
            field: FieldId::TerminalHighlight,
            label: strings::EDITOR_LABEL_HIGHLIGHT_PROFILE,
            profiles: &context.highlight_profiles,
            unit: settings.highlight_profile,
            inherited: resolution.highlight(),
            edit: TerminalEdit::HighlightProfile,
        }
        .view(fields),
    ]
    .spacing(ROW_GAP)
    .into()
}

/// The rows of the Terminal section: keepalive, key mapping, logging and how the terminal takes input.
pub fn view<'a>(fields: &FieldView<'_>, context: &EditorContext) -> Element<'a, Message> {
    let terminal = &fields.form.general().terminal;
    let settings = terminal.settings();
    let scrollback = terminal.scrollback();
    let resolution = fields.form.resolution();
    let units = UnitRows::new(fields);
    let group = resolution.effective().terminal.as_ref();
    let builtin = TerminalGroupSettings::builtin();
    let logging = settings.logging;
    column![
        ProfileRow {
            field: FieldId::TerminalKeepalive,
            label: strings::EDITOR_LABEL_KEEPALIVE_PROFILE,
            profiles: &context.keepalive_profiles,
            unit: settings.keepalive_profile,
            inherited: resolution.keepalive(),
            edit: TerminalEdit::KeepaliveProfile,
        }
        .view(fields),
        ProfileRow {
            field: FieldId::TerminalKeyMapping,
            label: strings::EDITOR_LABEL_KEY_MAPPING_PROFILE,
            profiles: &context.key_mapping_profiles,
            unit: settings.key_mapping_profile,
            inherited: resolution.key_mapping(),
            edit: TerminalEdit::KeyMappingProfile,
        }
        .view(fields),
        logging_row(
            fields,
            logging,
            inherited_or(resolution.logging(), builtin.logging)
        ),
        input_row(
            fields,
            FieldId::TerminalCursorBlink,
            strings::EDITOR_LABEL_CURSOR_BLINK,
            &[strings::EDITOR_NOTE_CURSOR_BLINK],
            settings.cursor_blink,
            units.inherited(
                group,
                TerminalGroupSettings::builtin,
                |s| &s.cursor_blink,
                |r| r.cursor_blink,
            ),
            TerminalEdit::CursorBlink,
        ),
        scrollback_row(
            fields,
            scrollback,
            units.inherited(
                group,
                TerminalGroupSettings::builtin,
                |s| &s.scrollback_lines,
                |r| r.scrollback_lines,
            ),
        ),
        input_row(
            fields,
            FieldId::TerminalTextBlink,
            strings::EDITOR_LABEL_TEXT_BLINK,
            &[strings::EDITOR_NOTE_TEXT_BLINK],
            settings.text_blink,
            units.inherited(
                group,
                TerminalGroupSettings::builtin,
                |s| &s.text_blink,
                |r| r.text_blink,
            ),
            TerminalEdit::TextBlink,
        ),
        input_row(
            fields,
            FieldId::TerminalCopyOnSelect,
            strings::EDITOR_LABEL_COPY_ON_SELECT,
            &[],
            settings.copy_on_select,
            inherited_or(resolution.copy_on_select(), builtin.copy_on_select),
            TerminalEdit::CopyOnSelect,
        ),
        input_row(
            fields,
            FieldId::TerminalConfirmPaste,
            strings::EDITOR_LABEL_CONFIRM_MULTILINE_PASTE,
            &[],
            settings.confirm_multiline_paste,
            inherited_or(
                resolution.confirm_multiline_paste(),
                builtin.confirm_multiline_paste
            ),
            TerminalEdit::ConfirmMultilinePaste,
        ),
        input_row(
            fields,
            FieldId::TerminalAlternateScroll,
            strings::EDITOR_LABEL_ALTERNATE_SCROLL,
            &[],
            settings.alternate_scroll,
            inherited_or(resolution.alternate_scroll(), builtin.alternate_scroll),
            TerminalEdit::AlternateScroll,
        ),
        word_delimiters_row(
            fields,
            terminal.word_delimiters(),
            units.inherited(
                group,
                TerminalGroupSettings::builtin,
                |s| &s.word_delimiters,
                |r| r.word_delimiters,
            ),
        ),
        scripts_read_row(fields, !settings.scripts_read_blocked),
    ]
    .spacing(ROW_GAP)
    .into()
}

/// `inherited`, or `value` from the built-in baseline for a protocol that does not resolve the
/// unit.
fn inherited_or<T>(inherited: Option<Inherited<T>>, value: T) -> Inherited<T> {
    inherited.unwrap_or(Inherited {
        value,
        source: FieldSource::BuiltIn,
    })
}

/// The logging row. A session, profile or bulk edit chooses on or off; leaving it to what it
/// inherits is the reset button.
fn logging_row<'a>(
    fields: &FieldView<'_>,
    unit: SessionLogging,
    inherited: Inherited<SessionLogging>,
) -> Element<'a, Message> {
    let edit = |value| Message::Edit(Edit::Terminal(TerminalEdit::Logging(value)));
    let resolved = match inherited.value {
        SessionLogging::Inherit => SessionLogging::Off,
        other => other,
    };
    let current = match unit {
        SessionLogging::Inherit => resolved,
        set => set,
    };
    let state = UnitState::new(unit != SessionLogging::Inherit, || {
        strings::editor_inherited_caption(
            strings::editor_on_off(resolved == SessionLogging::On),
            &inherited.source,
        )
    });
    fields.unit_row(
        FieldId::SessionLogging,
        strings::EDITOR_LABEL_SESSION_LOGGING,
        &state,
        strings::session_logging_label(current).to_owned(),
        move || {
            fields.choice(
                FieldId::SessionLogging,
                logging_options(),
                Some(&current),
                edit,
            )
        },
    )
}

/// The scrollback row: a text field showing what the unit resolves to until it is set. The text
/// stays as typed, so a draft that is no number is flagged by its error line.
fn scrollback_row<'a>(
    fields: &FieldView<'_>,
    unit: Option<&str>,
    inherited: Inherited<u32>,
) -> Element<'a, Message> {
    let field = FieldId::TerminalScrollback;
    // What the terminal keeps: a stored value above the maximum is clamped when used.
    let inherited_lines = inherited.value.min(SCROLLBACK_MAX_LINES).to_string();
    let shown = unit.map_or_else(|| inherited_lines.clone(), str::to_owned);
    let state = UnitState::new(unit.is_some(), || {
        strings::editor_inherited_caption(&inherited_lines, &inherited.source)
    });
    let row = fields.noted_unit_row(
        field,
        strings::EDITOR_LABEL_SCROLLBACK,
        &[strings::EDITOR_NOTE_SCROLLBACK],
        &state,
        shown.clone(),
        move || {
            fields
                .input(field, strings::EDITOR_SCROLLBACK_PLACEHOLDER, &shown)
                .on_input(|text| Message::Edit(Edit::Terminal(TerminalEdit::Scrollback(text))))
                .into()
        },
    );
    match fields.form.scrollback_cap() {
        Some(cap) if fields.applies(field) && fields.row_shown() => {
            column![row, note(strings::editor_scrollback_cap(cap))]
                .spacing(4)
                .into()
        }
        _ => row,
    }
}

/// The word delimiters row: a text field showing what the unit resolves to until it is set.
/// Clearing the text keeps the field empty while editing; saving it unsets the unit.
fn word_delimiters_row<'a>(
    fields: &FieldView<'_>,
    unit: Option<&str>,
    inherited: Inherited<WordDelimiters>,
) -> Element<'a, Message> {
    let field = FieldId::TerminalWordDelimiters;
    let inherited_text = inherited.value.as_str();
    let shown = unit.unwrap_or(inherited_text).to_owned();
    let state = UnitState::new(unit.is_some(), || {
        strings::editor_inherited_caption(inherited_text, &inherited.source)
    });
    fields.noted_unit_row(
        field,
        strings::EDITOR_LABEL_WORD_DELIMITERS,
        &[strings::EDITOR_NOTE_WORD_DELIMITERS],
        &state,
        shown.clone(),
        move || {
            fields
                .input(field, strings::EDITOR_WORD_DELIMITERS_PLACEHOLDER, &shown)
                .on_input(|text| Message::Edit(Edit::Terminal(TerminalEdit::WordDelimiters(text))))
                .into()
        },
    )
}

/// Whether scripts may read the tab: a plain box, the session's own choice with nothing to
/// inherit and no reset. A bulk edit draws it three-way (unchanged, allow, block).
fn scripts_read_row<'a>(fields: &FieldView<'_>, may_read: bool) -> Element<'a, Message> {
    fields.toggle_row(
        FieldId::TerminalScriptsRead,
        strings::EDITOR_LABEL_SCRIPTS_READ,
        &[strings::EDITOR_NOTE_SCRIPTS_READ],
        strings::editor_on_off(may_read).to_owned(),
        may_read,
        Some(|may| Message::Edit(Edit::Terminal(TerminalEdit::ScriptsMayRead(may)))),
    )
}

/// An input option: a box showing what the unit resolves to until it is set.
pub(super) fn input_row<'a>(
    fields: &FieldView<'_>,
    field: FieldId,
    label: &'static str,
    notes: &[&'static str],
    unit: Option<bool>,
    inherited: Inherited<bool>,
    edit: fn(Option<bool>) -> TerminalEdit,
) -> Element<'a, Message> {
    let on = unit.unwrap_or(inherited.value);
    let state = UnitState::new(unit.is_some(), || {
        strings::editor_inherited_caption(
            strings::editor_on_off(inherited.value),
            &inherited.source,
        )
    });
    fields.noted_unit_toggle_row(
        field,
        label,
        notes,
        &state,
        strings::editor_on_off(on).to_owned(),
        on,
        move |value| Message::Edit(Edit::Terminal(edit(Some(value)))),
    )
}

/// A profile picker row of the Terminal group.
struct ProfileRow<'p, Id> {
    field: FieldId,
    label: &'static str,
    profiles: &'p [ProfileInfo<Id>],
    unit: Option<ProfileChoice<Id>>,
    inherited: Option<Inherited<ProfileChoice<Id>>>,
    edit: fn(Option<ProfileChoice<Id>>) -> TerminalEdit,
}

impl<Id: Copy + PartialEq> ProfileRow<'_, Id> {
    fn view<'a>(self, fields: &FieldView<'_>) -> Element<'a, Message>
    where
        Id: 'a,
    {
        let Self {
            field,
            label,
            profiles,
            unit,
            inherited,
            edit,
            ..
        } = self;
        let inherited = inherited.unwrap_or(Inherited {
            value: ProfileChoice::Off,
            source: FieldSource::BuiltIn,
        });
        let current = unit.unwrap_or(inherited.value);
        let options = unit_options(profiles, current.id());
        let name_of = |choice: ProfileChoice<Id>| {
            options
                .iter()
                .find(|option| option.value == choice)
                .map(|option| option.label.clone())
                .unwrap_or_default()
        };
        let state = UnitState::new(unit.is_some(), || {
            strings::editor_inherited_caption(&name_of(inherited.value), &inherited.source)
        });
        let shown = name_of(current);
        fields.unit_row(field, label, &state, shown, move || {
            fields.choice(field, options, Some(&current), move |choice| {
                Message::Edit(Edit::Terminal(edit(Some(choice))))
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use iced::Rectangle;
    use iced::advanced::widget::operation::text_input::TextInput;
    use iced::advanced::widget::{Id, Operation};
    use transitus_core::model::{
        DEFAULT_WORD_DELIMITERS, FolderId, ProtocolConfig, ProtocolProfileId, SessionId,
        SshProtocolProfile, SshSessionConfig, TelnetSessionConfig, TerminalOverrides,
        TypographyGroupSettings,
    };
    use transitus_core::profiles::{ProfileStore, Profiles};
    use transitus_term::session_log::SessionLogPolicy;

    use super::super::EditorIds;
    use super::super::store::EditorStore;
    use super::*;
    use crate::dialogs::session_editor::form::SessionForm;
    use crate::dialogs::session_editor::protocol_tabs::blank_config;
    use crate::panels::focus_probe::Probe;

    fn session(protocol: ProtocolConfig, terminal: TerminalSettings) -> Session {
        Session {
            accent: None,
            id: SessionId::random(),
            name: "sw".to_owned(),
            folder: Some(FolderId::random()),
            tags: Vec::new(),
            protocol,
            schema_version: Session::SCHEMA_VERSION,
            description: String::new(),
            notes: String::new(),
            protocol_profile: None,
            terminal,
            order: Some(7),
        }
    }

    fn chosen() -> TerminalSettings {
        TerminalSettings {
            color_profile: Some(ProfileChoice::Use(ColorProfileId::random())),
            highlight_profile: Some(ProfileChoice::Use(HighlightProfileId::random())),
            keepalive_profile: Some(ProfileChoice::Use(KeepaliveProfileId::random())),
            key_mapping_profile: Some(ProfileChoice::Use(KeyMappingProfileId::random())),
            logging: SessionLogging::On,
            cursor_blink: Some(false),
            scrollback_lines: Some(3000),
            ..TerminalSettings::default()
        }
    }

    fn terminal_protocols() -> Vec<ProtocolConfig> {
        vec![
            ProtocolConfig::Ssh(SshSessionConfig {
                host: "h".to_owned(),
                ..Default::default()
            }),
            ProtocolConfig::Telnet(TelnetSessionConfig {
                connect_timeout_secs: None,
                connect_attempts: None,
                host: "h".to_owned(),
                port: Some(23),
                terminal_type: Some("xterm".to_owned()),
                credential: None,
                proxy: None,
                allow_cleartext_credential: None,
            }),
            blank_config(ProtocolKind::Serial),
        ]
    }

    fn apply(form: &SessionForm, session: &mut Session) {
        form.apply_to(session);
    }

    #[test]
    fn each_terminal_protocol_round_trips_its_choices() {
        for protocol in terminal_protocols() {
            let stored = session(protocol, chosen());
            let form = SessionForm::from_session(&stored, FieldPolicy::default());
            let drafted = &form.general().terminal;
            assert_eq!(drafted.scrollback(), Some("3000"));
            assert_eq!(
                drafted.settings(),
                &TerminalSettings {
                    scrollback_lines: None,
                    ..stored.terminal.clone()
                }
            );

            let mut saved = session(stored.protocol.clone(), TerminalSettings::default());
            apply(&form, &mut saved);

            assert_eq!(saved.terminal, stored.terminal, "{:?}", stored.protocol);
        }
    }

    #[test]
    fn choosing_use_default_and_the_app_setting_stores_no_override() {
        for protocol in terminal_protocols() {
            let mut stored = session(protocol, chosen());
            let mut form = SessionForm::from_session(&stored, FieldPolicy::default());
            for edit in [
                TerminalEdit::ColorProfile(None),
                TerminalEdit::HighlightProfile(None),
                TerminalEdit::KeepaliveProfile(None),
                TerminalEdit::KeyMappingProfile(None),
                TerminalEdit::Logging(SessionLogging::Inherit),
                TerminalEdit::CursorBlink(None),
            ] {
                form.edit(Edit::Terminal(edit)).expect("editable");
            }
            form.edit(Edit::Inherit(FieldId::TerminalScrollback))
                .expect("editable");

            apply(&form, &mut stored);

            assert_eq!(stored.terminal, TerminalSettings::default());
        }
    }

    #[test]
    fn the_key_mapping_picker_stores_a_profile_off_or_nothing_and_resets_to_inherit() {
        let chosen = ProfileChoice::Use(KeyMappingProfileId::random());
        for protocol in terminal_protocols() {
            let mut stored = session(protocol, TerminalSettings::default());
            let mut form = SessionForm::from_session(&stored, FieldPolicy::default());
            for choice in [Some(chosen), Some(ProfileChoice::Off)] {
                form.edit(Edit::Terminal(TerminalEdit::KeyMappingProfile(choice)))
                    .expect("editable");
                apply(&form, &mut stored);
                assert_eq!(stored.terminal.key_mapping_profile, choice);
                let reopened = SessionForm::from_session(&stored, FieldPolicy::default());
                assert_eq!(
                    reopened.general().terminal.settings().key_mapping_profile,
                    choice
                );
            }

            form.edit(Edit::Inherit(FieldId::TerminalKeyMapping))
                .expect("editable");
            apply(&form, &mut stored);
            assert_eq!(stored.terminal.key_mapping_profile, None);
        }
    }

    #[test]
    fn editing_an_unrelated_field_keeps_the_terminal_settings_order_and_ssh_options() {
        let mut ssh = SshSessionConfig {
            host: "h".to_owned(),
            ..Default::default()
        };
        ssh.options.agent_forwarding = Some(true);
        let mut stored = session(ProtocolConfig::Ssh(ssh), chosen());
        let before = stored.clone();
        let mut form = SessionForm::from_session(&stored, FieldPolicy::default());
        form.edit(Edit::Name("renamed".to_owned())).expect("name");

        apply(&form, &mut stored);

        assert_eq!(stored.name, "renamed");
        assert_eq!(stored.terminal, before.terminal);
        assert_eq!(stored.order, Some(7));
        let (ProtocolConfig::Ssh(saved), ProtocolConfig::Ssh(original)) =
            (&stored.protocol, &before.protocol)
        else {
            panic!("ssh config");
        };
        assert_eq!(saved.options, original.options);
        assert!(saved.options.effective().agent_forwarding);
    }

    #[test]
    fn a_remote_desktop_session_neither_shows_nor_changes_the_terminal_settings() {
        for kind in [ProtocolKind::Rdp, ProtocolKind::Vnc] {
            assert!(!TerminalForm::applies_to(kind));
            let mut stored = session(blank_config(kind), TerminalSettings::default());
            let mut form = SessionForm::from_session(&stored, FieldPolicy::default());
            form.edit(Edit::Terminal(TerminalEdit::Logging(SessionLogging::On)))
                .expect("the form takes the edit");

            apply(&form, &mut stored);

            assert_eq!(stored.terminal, TerminalSettings::default(), "{kind:?}");
        }
    }

    #[test]
    fn a_locked_logging_choice_refuses_edits_and_keeps_the_stored_value() {
        let mut stored = session(
            terminal_protocols().remove(0),
            TerminalSettings {
                logging: SessionLogging::Off,
                ..chosen()
            },
        );
        let policy = FieldPolicy::locking([FieldId::SessionLogging]);
        let mut form = SessionForm::from_session(&stored, policy);

        let refused = form.edit(Edit::Terminal(TerminalEdit::Logging(SessionLogging::On)));
        form.edit(Edit::Terminal(TerminalEdit::ColorProfile(None)))
            .expect("profiles stay editable");
        apply(&form, &mut stored);

        assert_eq!(
            refused,
            Err(crate::dialogs::session_editor::form::Rejected(
                FieldId::SessionLogging
            ))
        );
        assert_eq!(stored.terminal.logging, SessionLogging::Off);
        assert_eq!(stored.terminal.color_profile, None);
    }

    #[test]
    fn only_a_forced_off_logging_policy_locks_the_logging_choice() {
        let locked = transitus_core::settings::LockedFields {
            session_logging_default: true,
            ..Default::default()
        };

        let default_on = FieldPolicy::from_settings(&locked, SessionLogPolicy::unrestricted());
        assert!(default_on.allows(FieldId::SessionLogging));
        assert!(default_on.allows(FieldId::TerminalColor));
        let forced_off = FieldPolicy::from_settings(&locked, SessionLogPolicy::forced_off());
        assert!(!forced_off.allows(FieldId::SessionLogging));
        assert!(forced_off.allows(FieldId::TerminalColor));
        let open =
            FieldPolicy::from_settings(&Default::default(), SessionLogPolicy::unrestricted());
        assert!(open.allows(FieldId::SessionLogging));
    }

    #[test]
    fn a_logging_default_locked_on_still_lets_a_session_choose_and_save_its_logging() {
        let locked = transitus_core::settings::LockedFields {
            session_logging_default: true,
            ..Default::default()
        };
        let mut stored = session(
            terminal_protocols().remove(0),
            TerminalSettings {
                logging: SessionLogging::Off,
                ..chosen()
            },
        );
        let policy = FieldPolicy::from_settings(&locked, SessionLogPolicy::unrestricted());
        let mut form = SessionForm::from_session(&stored, policy);

        form.edit(Edit::Terminal(TerminalEdit::Logging(SessionLogging::On)))
            .expect("the logging choice is editable");
        apply(&form, &mut stored);

        assert_eq!(stored.terminal.logging, SessionLogging::On);
    }

    #[test]
    fn a_forced_off_logging_policy_refuses_the_logging_edit() {
        let locked = transitus_core::settings::LockedFields {
            session_logging_default: true,
            ..Default::default()
        };
        let stored = session(
            terminal_protocols().remove(0),
            TerminalSettings {
                logging: SessionLogging::Off,
                ..chosen()
            },
        );
        let policy = FieldPolicy::from_settings(&locked, SessionLogPolicy::forced_off());
        let mut form = SessionForm::from_session(&stored, policy);

        let refused = form.edit(Edit::Terminal(TerminalEdit::Logging(SessionLogging::On)));

        assert_eq!(
            refused,
            Err(crate::dialogs::session_editor::form::Rejected(
                FieldId::SessionLogging
            ))
        );
    }

    #[test]
    fn a_deleted_profile_stays_selectable_as_missing_and_is_kept_on_save() {
        let gone = ColorProfileId::random();
        let mut stored = session(
            terminal_protocols().remove(0),
            TerminalSettings {
                color_profile: Some(ProfileChoice::Use(gone)),
                ..TerminalSettings::default()
            },
        );
        let form = SessionForm::from_session(&stored, FieldPolicy::default());

        let selected = form
            .general()
            .terminal
            .settings()
            .color_profile
            .and_then(ProfileChoice::id);
        let options = unit_options(&[], selected);
        apply(&form, &mut stored);

        let kept = options.last().expect("an option");
        assert_eq!(kept.value, ProfileChoice::Use(gone));
        assert_eq!(kept.label, strings::EDITOR_PROFILE_MISSING);
        assert_eq!(
            stored.terminal.color_profile,
            Some(ProfileChoice::Use(gone))
        );
    }

    #[test]
    fn the_logging_choices_are_off_and_on() {
        let labels: Vec<String> = logging_options().into_iter().map(|c| c.label).collect();

        assert_eq!(labels, ["Off for this session", "On for this session"]);
    }

    #[test]
    fn a_new_form_starts_with_the_defaults_and_stays_clean() {
        let form = SessionForm::new_session(None, FieldPolicy::default());

        assert_eq!(
            form.general().terminal.settings(),
            &TerminalSettings::default()
        );
        assert!(!form.is_dirty());
    }

    struct NoRefs;

    impl super::super::store::References for NoRefs {
        fn has_folder(&self, _: FolderId) -> bool {
            false
        }

        fn has_session(&self, _: SessionId) -> bool {
            false
        }
    }

    fn blank_session(kind: ProtocolKind) -> Session {
        let mut stored = session(blank_config(kind), TerminalSettings::default());
        stored.folder = None;
        stored
    }

    fn scrollback_flagged(form: &SessionForm) -> bool {
        form.validate(&NoRefs).contains(&FormError::new(
            FieldId::TerminalScrollback,
            ErrorKind::ScrollbackInvalid,
        ))
    }

    fn edit_scrollback(form: &mut SessionForm, text: &str) {
        form.edit(Edit::Terminal(TerminalEdit::Scrollback(text.to_owned())))
            .expect("editable");
    }

    #[test]
    fn an_untouched_session_stores_neither_unit_and_an_edit_then_a_reset_stores_nothing() {
        for protocol in terminal_protocols() {
            let untouched = session(protocol, TerminalSettings::default());
            let mut form = SessionForm::from_session(&untouched, FieldPolicy::default());
            let mut saved = untouched.clone();
            apply(&form, &mut saved);
            assert_eq!(saved, untouched);
            assert!(!form.is_dirty());

            form.edit(Edit::Terminal(TerminalEdit::CursorBlink(Some(true))))
                .expect("blink");
            edit_scrollback(&mut form, "10000");
            apply(&form, &mut saved);
            assert_eq!(saved.terminal.cursor_blink, Some(true), "an explicit value");
            assert_eq!(saved.terminal.scrollback_lines, Some(10_000));
            assert!(form.is_dirty());

            form.edit(Edit::Inherit(FieldId::TerminalCursorBlink))
                .expect("reset blink");
            form.edit(Edit::Inherit(FieldId::TerminalScrollback))
                .expect("reset scrollback");
            apply(&form, &mut saved);

            assert_eq!(saved, untouched, "{:?}", untouched.protocol);
            assert!(!form.is_dirty());
        }
    }

    #[test]
    fn each_terminal_protocol_saves_both_values_and_reads_them_back() {
        for kind in [
            ProtocolKind::Ssh,
            ProtocolKind::Telnet,
            ProtocolKind::Serial,
        ] {
            let mut stored = blank_session(kind);
            let mut form = SessionForm::from_session(&stored, FieldPolicy::default());
            form.edit(Edit::Terminal(TerminalEdit::CursorBlink(Some(false))))
                .expect("blink");
            edit_scrollback(&mut form, " 25000 ");

            apply(&form, &mut stored);

            assert_eq!(stored.terminal.cursor_blink, Some(false), "{kind:?}");
            assert_eq!(stored.terminal.scrollback_lines, Some(25_000), "{kind:?}");
            let reopened = SessionForm::from_session(&stored, FieldPolicy::default());
            assert_eq!(reopened.general().terminal.scrollback(), Some("25000"));
            assert_eq!(
                reopened.general().terminal.settings().cursor_blink,
                Some(false)
            );
        }
    }

    #[test]
    fn a_scrollback_that_is_no_number_in_range_is_a_form_error_and_zero_and_the_maximum_save() {
        for kind in [
            ProtocolKind::Ssh,
            ProtocolKind::Telnet,
            ProtocolKind::Serial,
        ] {
            for bad in ["12a", "", "  ", "-1", "100001", "4294967296", "1.5"] {
                let mut form =
                    SessionForm::from_session(&blank_session(kind), FieldPolicy::default());
                edit_scrollback(&mut form, bad);

                assert!(scrollback_flagged(&form), "{kind:?} {bad:?}");
                let mut saved = blank_session(kind);
                saved.terminal.scrollback_lines = Some(500);
                apply(&form, &mut saved);
                assert_eq!(
                    saved.terminal.scrollback_lines,
                    Some(500),
                    "kept, not guessed"
                );
            }
            for (good, lines) in [("0", 0), ("100000", SCROLLBACK_MAX_LINES)] {
                let mut form =
                    SessionForm::from_session(&blank_session(kind), FieldPolicy::default());
                edit_scrollback(&mut form, good);
                assert!(!scrollback_flagged(&form), "{kind:?} {good:?}");
                let mut saved = blank_session(kind);
                apply(&form, &mut saved);
                assert_eq!(saved.terminal.scrollback_lines, Some(lines));
            }
        }
    }

    #[test]
    fn a_stored_scrollback_above_the_maximum_is_flagged_until_it_is_fixed() {
        let mut stored = blank_session(ProtocolKind::Ssh);
        stored.terminal.scrollback_lines = Some(SCROLLBACK_MAX_LINES + 1);
        let mut form = SessionForm::from_session(&stored, FieldPolicy::default());
        let mut saved = stored.clone();
        apply(&form, &mut saved);
        assert_eq!(saved, stored, "an untouched value is kept as written");
        assert!(scrollback_flagged(&form));

        edit_scrollback(&mut form, "100000");

        assert!(!scrollback_flagged(&form));
    }

    fn above_cap(form: &SessionForm) -> bool {
        form.validate(&NoRefs).contains(&FormError::new(
            FieldId::TerminalScrollback,
            ErrorKind::ScrollbackAboveCap,
        ))
    }

    fn capped(cap: u32) -> FieldPolicy {
        FieldPolicy::default().with_scrollback_cap(Some(cap))
    }

    #[test]
    fn a_scrollback_above_the_administrators_cap_is_refused_and_the_cap_itself_saves() {
        for kind in [
            ProtocolKind::Ssh,
            ProtocolKind::Telnet,
            ProtocolKind::Serial,
        ] {
            let mut form = SessionForm::from_session(&blank_session(kind), capped(10_000));

            edit_scrollback(&mut form, "15000");
            assert!(above_cap(&form), "{kind:?}");
            assert!(!scrollback_flagged(&form), "a number, only too large");

            for fine in ["10000", "9999", "0"] {
                edit_scrollback(&mut form, fine);
                assert!(!above_cap(&form), "{kind:?} {fine}");
            }
            edit_scrollback(&mut form, "12a");
            assert!(scrollback_flagged(&form) && !above_cap(&form), "{kind:?}");
        }
        let mut free =
            SessionForm::from_session(&blank_session(ProtocolKind::Ssh), FieldPolicy::default());
        edit_scrollback(&mut free, "100000");
        assert!(!above_cap(&free), "no cap, no refusal");
    }

    #[test]
    fn a_stored_scrollback_above_the_cap_stays_and_does_not_block_other_edits() {
        let mut stored = blank_session(ProtocolKind::Ssh);
        stored.terminal.scrollback_lines = Some(50_000);
        let mut form = SessionForm::from_session(&stored, capped(10_000));
        assert!(!above_cap(&form), "held as stored");
        let mut saved = stored.clone();
        apply(&form, &mut saved);
        assert_eq!(saved, stored, "the stored value is written back as it was");

        edit_scrollback(&mut form, "60000");
        assert!(above_cap(&form), "a changed value above the cap is refused");
        edit_scrollback(&mut form, "50000");
        assert!(!above_cap(&form), "back to the stored value");
        edit_scrollback(&mut form, "8000");
        assert!(!above_cap(&form));
    }

    #[test]
    fn the_scrollback_row_names_the_cap_only_while_the_administrator_sets_one() {
        let note = strings::editor_scrollback_cap(10_000);
        assert_eq!(note, "Limited to 10000 lines by your administrator");
        let stored = blank_session(ProtocolKind::Ssh);

        let capped_form = SessionForm::from_session(&stored, capped(10_000));
        assert!(general_texts(&capped_form, &context()).contains(&note));

        let free = SessionForm::from_session(&stored, FieldPolicy::default());
        let shown = general_texts(&free, &context());
        assert!(
            !shown
                .iter()
                .any(|line| line.contains("by your administrator"))
        );
        assert!(shown.contains(&strings::EDITOR_NOTE_SCROLLBACK.to_owned()));
    }

    #[test]
    fn the_error_text_names_the_range_the_editor_accepts() {
        assert_eq!(
            strings::form_error(ErrorKind::ScrollbackInvalid),
            format!("Enter a number from 0 to {}", "100,000")
        );
        assert_eq!(SCROLLBACK_MAX_LINES, 100_000);
    }

    #[test]
    fn the_other_protocols_neither_show_nor_change_the_rows() {
        for kind in [
            ProtocolKind::Rdp,
            ProtocolKind::Vnc,
            ProtocolKind::Ftp,
            ProtocolKind::Sftp,
            ProtocolKind::Scp,
        ] {
            assert!(!TerminalForm::applies_to(kind), "{kind:?}");
            let mut stored = blank_session(kind);
            let mut form = SessionForm::from_session(&stored, FieldPolicy::default());
            form.edit(Edit::Terminal(TerminalEdit::CursorBlink(Some(false))))
                .expect("the form takes the edit");
            edit_scrollback(&mut form, "abc");

            apply(&form, &mut stored);

            assert_eq!(stored.terminal, TerminalSettings::default(), "{kind:?}");
            assert!(
                !scrollback_flagged(&form),
                "{kind:?}: no error for a hidden row"
            );
            let shown = general_texts(&form, &context());
            for label in [
                strings::EDITOR_LABEL_CURSOR_BLINK,
                strings::EDITOR_LABEL_SCROLLBACK,
            ] {
                assert!(!shown.contains(&label.to_owned()), "{kind:?} {label}");
            }
        }
    }

    #[test]
    fn the_terminal_protocols_show_both_rows_with_their_notes() {
        for kind in [
            ProtocolKind::Ssh,
            ProtocolKind::Telnet,
            ProtocolKind::Serial,
        ] {
            let form = SessionForm::from_session(&blank_session(kind), FieldPolicy::default());

            let shown = general_texts(&form, &context());

            for line in [
                strings::EDITOR_LABEL_CURSOR_BLINK,
                strings::EDITOR_NOTE_CURSOR_BLINK,
                strings::EDITOR_LABEL_SCROLLBACK,
                strings::EDITOR_NOTE_SCROLLBACK,
            ] {
                assert!(shown.contains(&line.to_owned()), "{kind:?} {line}");
            }
        }
    }

    #[test]
    fn unchecking_scripts_may_read_blocks_the_session_and_checking_it_stores_nothing() {
        for protocol in terminal_protocols() {
            let untouched = session(protocol, TerminalSettings::default());
            let mut form = SessionForm::from_session(&untouched, FieldPolicy::default());
            let mut saved = untouched.clone();

            form.edit(Edit::Terminal(TerminalEdit::ScriptsMayRead(false)))
                .expect("editable");
            apply(&form, &mut saved);
            assert!(form.is_dirty());
            assert!(saved.terminal.scripts_read_blocked);
            let file = toml::to_string(&saved).expect("serialize");
            assert!(file.contains("scripts_read_blocked = true"), "{file}");

            form.edit(Edit::Terminal(TerminalEdit::ScriptsMayRead(true)))
                .expect("editable");
            apply(&form, &mut saved);
            assert!(!form.is_dirty());
            assert_eq!(saved, untouched, "{:?}", untouched.protocol);
            let file = toml::to_string(&saved).expect("serialize");
            assert!(!file.contains("scripts_read_blocked"), "{file}");
        }
    }

    #[test]
    fn the_scripts_read_row_is_shown_for_terminal_protocols_only_and_never_resets() {
        for kind in [
            ProtocolKind::Ssh,
            ProtocolKind::Telnet,
            ProtocolKind::Serial,
            ProtocolKind::LocalShell,
            ProtocolKind::Rdp,
            ProtocolKind::Vnc,
            ProtocolKind::Ftp,
            ProtocolKind::Sftp,
            ProtocolKind::Scp,
        ] {
            let open = blank_session(kind);
            let mut stored = open.clone();
            stored.terminal.scripts_read_blocked = true;
            let resets = |session: &Session| {
                let form = SessionForm::from_session(session, FieldPolicy::default());
                let shown = general_texts(&form, &context());
                let count = shown
                    .iter()
                    .filter(|text| *text == strings::EDITOR_RESET_INHERITED)
                    .count();
                (shown, count)
            };
            let (shown, blocked_resets) = resets(&stored);
            let has_row = TerminalForm::applies_to(kind);
            for line in [
                strings::EDITOR_LABEL_SCRIPTS_READ,
                strings::EDITOR_NOTE_SCRIPTS_READ,
            ] {
                assert_eq!(shown.contains(&line.to_owned()), has_row, "{kind:?} {line}");
            }
            assert_eq!(
                blocked_resets,
                resets(&open).1,
                "{kind:?}: blocking adds no reset to inherited"
            );
        }
    }

    #[test]
    fn the_keyboard_unchecks_scripts_may_read() {
        let form =
            SessionForm::from_session(&blank_session(ProtocolKind::Ssh), FieldPolicy::default());
        let context = context();

        let taps = Probe::new(view(&FieldView::new(&form, &[]), &context))
            .activate_each(iced::keyboard::key::Named::Space);

        assert!(
            taps.iter().flatten().any(|message| matches!(
                message,
                Message::Edit(Edit::Terminal(TerminalEdit::ScriptsMayRead(false)))
            )),
            "Space on the checked box blocks script reads"
        );
    }

    #[test]
    fn the_rows_name_the_tier_their_inherited_value_comes_from() {
        let dir = tempfile::tempdir().expect("tempdir");
        let default_id = save_profile(dir.path(), "Lab default", Some(false), Some(5000));
        Profiles::<SshProtocolProfile>::open(dir.path())
            .expect("open")
            .set_default(Some(default_id))
            .expect("default");
        let named = save_profile(dir.path(), "Quiet", None, Some(20_000));
        let context = context_in(dir.path());
        let texts = |profile: Option<ProtocolProfileId>| {
            let mut form = SessionForm::from_session(
                &blank_session(ProtocolKind::Ssh),
                FieldPolicy::default(),
            );
            form.edit(Edit::ProtocolProfile(profile)).expect("profile");
            form.set_parents(context.parents.clone());
            general_texts(&form, &context)
        };
        let caption = |value: &str, source: &str| format!("Inherited: {value} (from {source})");

        let by_default = texts(None);
        assert!(
            by_default.contains(&caption("Off", "Default (Lab default)")),
            "{by_default:?}"
        );
        assert!(by_default.contains(&caption("5000", "Default (Lab default)")));
        let by_name = texts(Some(named));
        assert!(by_name.contains(&caption("20000", "Quiet")), "{by_name:?}");
        assert!(
            by_name.contains(&caption("On", "Built-in")),
            "a unit the named profile leaves unset: {by_name:?}"
        );
        let own_dir = tempfile::tempdir().expect("tempdir");
        let plain = {
            let form = SessionForm::from_session(
                &blank_session(ProtocolKind::Ssh),
                FieldPolicy::default(),
            );
            general_texts(&form, &context_in(own_dir.path()))
        };
        assert!(plain.contains(&caption("10000", "Built-in")), "{plain:?}");
    }

    #[test]
    fn a_set_unit_shows_its_value_and_a_reset_instead_of_the_caption() {
        let mut stored = blank_session(ProtocolKind::Ssh);
        stored.terminal.scrollback_lines = Some(42);
        stored.terminal.cursor_blink = Some(false);
        let form = SessionForm::from_session(&stored, FieldPolicy::default());

        let context = context();
        let mut texts = Texts::default();
        Probe::new(view(&FieldView::new(&form, &[]), &context)).operate(&mut texts);
        let shown = texts.0;

        assert_eq!(
            shown
                .iter()
                .filter(|text| *text == strings::EDITOR_RESET_INHERITED)
                .count(),
            2,
            "{shown:?}"
        );
        assert!(
            !shown
                .iter()
                .any(|text| text.starts_with("Inherited:") && text.contains("42"))
        );
        let mut inputs = Inputs::default();
        Probe::new(view(&FieldView::new(&form, &[]), &context)).operate(&mut inputs);
        assert_eq!(inputs.0, ["42", DEFAULT_WORD_DELIMITERS]);
    }

    #[test]
    fn the_keyboard_reaches_both_controls_and_the_box_toggles() {
        let form =
            SessionForm::from_session(&blank_session(ProtocolKind::Ssh), FieldPolicy::default());
        let context = context();
        let view = || view(&FieldView::new(&form, &[]), &context);
        let mut inputs = Inputs::default();
        Probe::new(view()).operate(&mut inputs);
        assert_eq!(
            inputs.0,
            ["10000", DEFAULT_WORD_DELIMITERS],
            "the scrollback and word delimiters fields show the inherited values"
        );

        let taps = Probe::new(view()).activate_each(iced::keyboard::key::Named::Space);

        let toggled = taps.iter().flatten().any(|message| {
            matches!(
                message,
                Message::Edit(Edit::Terminal(TerminalEdit::CursorBlink(Some(false))))
            )
        });
        assert!(toggled, "Space on the blink box turns it off");
        let stops = Probe::new(view()).focusable_count();
        let mut set = blank_session(ProtocolKind::Ssh);
        set.terminal.cursor_blink = Some(true);
        set.terminal.scrollback_lines = Some(1);
        let set = SessionForm::from_session(&set, FieldPolicy::default());
        let with_resets =
            Probe::new(super::view(&FieldView::new(&set, &[]), &context)).focusable_count();
        assert_eq!(with_resets, stops + 2, "a reset button per set unit");
    }

    #[test]
    fn a_locked_scrollback_is_neither_edited_nor_validated_nor_written() {
        let mut stored = blank_session(ProtocolKind::Ssh);
        stored.terminal.scrollback_lines = Some(7);
        let policy = FieldPolicy::locking([FieldId::TerminalScrollback]);
        let mut form = SessionForm::from_session(&stored, policy);

        let refused = form.edit(Edit::Terminal(TerminalEdit::Scrollback("9".to_owned())));
        apply(&form, &mut stored);

        assert_eq!(
            refused,
            Err(crate::dialogs::session_editor::form::Rejected(
                FieldId::TerminalScrollback
            ))
        );
        assert_eq!(stored.terminal.scrollback_lines, Some(7));
        assert!(!scrollback_flagged(&form));
    }

    #[test]
    fn the_text_blink_toggle_stores_a_value_and_its_reset_clears_only_that_unit() {
        for protocol in terminal_protocols() {
            let untouched = session(protocol, TerminalSettings::default());
            let mut form = SessionForm::from_session(&untouched, FieldPolicy::default());
            let mut saved = untouched.clone();

            form.edit(Edit::Terminal(TerminalEdit::TextBlink(Some(false))))
                .expect("text blink");
            apply(&form, &mut saved);
            assert_eq!(saved.terminal.text_blink, Some(false));
            assert_eq!(saved.terminal.cursor_blink, None, "a separate unit");
            assert!(form.is_dirty());

            form.edit(Edit::Terminal(TerminalEdit::CursorBlink(Some(true))))
                .expect("cursor blink");
            form.edit(Edit::Inherit(FieldId::TerminalTextBlink))
                .expect("reset text blink");
            apply(&form, &mut saved);
            assert_eq!(saved.terminal.text_blink, None);
            assert_eq!(saved.terminal.cursor_blink, Some(true), "left alone");

            form.edit(Edit::Inherit(FieldId::TerminalCursorBlink))
                .expect("reset cursor blink");
            apply(&form, &mut saved);
            assert_eq!(saved, untouched, "{:?}", untouched.protocol);
            assert!(!form.is_dirty());
        }
    }

    #[test]
    fn the_text_blink_row_is_shown_with_its_note_for_terminal_protocols_only() {
        for kind in [
            ProtocolKind::Ssh,
            ProtocolKind::Telnet,
            ProtocolKind::Serial,
            ProtocolKind::Rdp,
            ProtocolKind::Vnc,
            ProtocolKind::Ftp,
            ProtocolKind::Sftp,
            ProtocolKind::Scp,
        ] {
            let mut stored = blank_session(kind);
            let mut form = SessionForm::from_session(&stored, FieldPolicy::default());
            let shown = general_texts(&form, &context());
            let has_row = TerminalForm::applies_to(kind);
            for line in [
                strings::EDITOR_LABEL_TEXT_BLINK,
                strings::EDITOR_NOTE_TEXT_BLINK,
            ] {
                assert_eq!(shown.contains(&line.to_owned()), has_row, "{kind:?} {line}");
            }

            form.edit(Edit::Terminal(TerminalEdit::TextBlink(Some(false))))
                .expect("the form takes the edit");
            apply(&form, &mut stored);
            assert_eq!(
                stored.terminal.text_blink,
                has_row.then_some(false),
                "{kind:?}"
            );
        }
    }

    fn edit_word_delimiters(form: &mut SessionForm, text: &str) {
        form.edit(Edit::Terminal(TerminalEdit::WordDelimiters(
            text.to_owned(),
        )))
        .expect("editable");
    }

    #[test]
    fn the_word_delimiters_row_is_shown_for_ssh_and_telnet_only() {
        for kind in [
            ProtocolKind::Ssh,
            ProtocolKind::Telnet,
            ProtocolKind::Serial,
            ProtocolKind::LocalShell,
            ProtocolKind::Rdp,
            ProtocolKind::Sftp,
        ] {
            let mut stored = blank_session(kind);
            let mut form = SessionForm::from_session(&stored, FieldPolicy::default());
            let has_row = matches!(kind, ProtocolKind::Ssh | ProtocolKind::Telnet);
            assert_eq!(
                form.shows(FieldId::TerminalWordDelimiters),
                has_row,
                "{kind:?}"
            );
            let shown = general_texts(&form, &context());
            for line in [
                strings::EDITOR_LABEL_WORD_DELIMITERS,
                strings::EDITOR_NOTE_WORD_DELIMITERS,
            ] {
                assert_eq!(shown.contains(&line.to_owned()), has_row, "{kind:?} {line}");
            }

            edit_word_delimiters(&mut form, ",;");
            apply(&form, &mut stored);
            let expected = if has_row { ",;" } else { "" };
            assert_eq!(
                stored.terminal.word_delimiters.as_str(),
                expected,
                "{kind:?}"
            );
        }
    }

    #[test]
    fn a_typed_word_delimiter_set_saves_and_a_blank_or_reset_one_inherits() {
        for kind in [ProtocolKind::Ssh, ProtocolKind::Telnet] {
            let untouched = blank_session(kind);
            let mut form = SessionForm::from_session(&untouched, FieldPolicy::default());
            assert_eq!(form.general().terminal.word_delimiters(), None);

            edit_word_delimiters(&mut form, " :@");
            let mut saved = untouched.clone();
            apply(&form, &mut saved);
            assert_eq!(saved.terminal.word_delimiters.as_str(), " :@", "{kind:?}");
            let reopened = SessionForm::from_session(&saved, FieldPolicy::default());
            assert_eq!(reopened.general().terminal.word_delimiters(), Some(" :@"));

            edit_word_delimiters(&mut form, "");
            assert_eq!(
                form.general().terminal.word_delimiters(),
                Some(""),
                "a cleared field stays empty while editing"
            );
            apply(&form, &mut saved);
            assert_eq!(saved, untouched, "{kind:?}: an empty text stores nothing");

            edit_word_delimiters(&mut form, "   ");
            apply(&form, &mut saved);
            assert_eq!(saved, untouched, "{kind:?}: blanks store nothing");

            edit_word_delimiters(&mut form, "|");
            form.edit(Edit::Inherit(FieldId::TerminalWordDelimiters))
                .expect("reset");
            apply(&form, &mut saved);
            assert_eq!(saved, untouched, "{kind:?}: a reset stores nothing");
            assert_eq!(form.general().terminal.word_delimiters(), None);
        }
    }

    #[test]
    fn the_word_delimiters_row_shows_the_inherited_set_until_one_is_typed() {
        let stored = blank_session(ProtocolKind::Ssh);
        let mut form = SessionForm::from_session(&stored, FieldPolicy::default());
        let caption =
            strings::editor_inherited_caption(DEFAULT_WORD_DELIMITERS, &FieldSource::BuiltIn);
        let context = context();
        let inputs = |form: &SessionForm| {
            let mut inputs = Inputs::default();
            Probe::new(view(&FieldView::new(form, &[]), &context)).operate(&mut inputs);
            inputs.0
        };
        assert!(general_texts(&form, &context).contains(&caption));
        assert_eq!(inputs(&form), ["10000", DEFAULT_WORD_DELIMITERS]);

        edit_word_delimiters(&mut form, ",;");
        let shown = general_texts(&form, &context);
        assert!(!shown.contains(&caption), "a set unit shows no caption");
        assert_eq!(inputs(&form), ["10000", ",;"]);

        edit_word_delimiters(&mut form, "");
        assert_eq!(
            inputs(&form),
            ["10000", strings::EDITOR_WORD_DELIMITERS_PLACEHOLDER],
            "a cleared field stays empty and shows its placeholder"
        );
    }

    #[test]
    fn the_text_blink_row_names_the_tier_and_the_keyboard_toggles_it() {
        let dir = tempfile::tempdir().expect("tempdir");
        let profile = SshProtocolProfile {
            terminal: TerminalOverrides {
                text_blink: Some(false),
                ..TerminalOverrides::default()
            },
            ..SshProtocolProfile::empty("Quiet".to_owned())
        };
        ProfileStore::<SshProtocolProfile>::open(dir.path())
            .expect("open")
            .save(&profile)
            .expect("save");
        let context = context_in(dir.path());
        let mut form =
            SessionForm::from_session(&blank_session(ProtocolKind::Ssh), FieldPolicy::default());

        let plain = general_texts(&form, &context);
        assert!(
            plain.contains(&"Inherited: On (from Built-in)".to_owned()),
            "{plain:?}"
        );

        form.edit(Edit::ProtocolProfile(Some(profile.id)))
            .expect("profile");
        form.set_parents(context.parents.clone());
        let named = general_texts(&form, &context);
        assert!(
            named.contains(&"Inherited: Off (from Quiet)".to_owned()),
            "{named:?}"
        );

        let taps = Probe::new(view(&FieldView::new(&form, &[]), &context))
            .activate_each(iced::keyboard::key::Named::Space);
        let toggled = taps.iter().flatten().any(|message| {
            matches!(
                message,
                Message::Edit(Edit::Terminal(TerminalEdit::TextBlink(Some(true))))
            )
        });
        assert!(toggled, "Space on the box turns the inherited off into on");
    }

    /// Saves an SSH profile with the given blink and scrollback units.
    fn save_profile(
        dir: &std::path::Path,
        name: &str,
        blink: Option<bool>,
        scrollback: Option<u32>,
    ) -> ProtocolProfileId {
        let profile = SshProtocolProfile {
            terminal: TerminalOverrides {
                cursor_blink: blink,
                scrollback_lines: scrollback,
                ..TerminalOverrides::default()
            },
            ..SshProtocolProfile::empty(name.to_owned())
        };
        ProfileStore::<SshProtocolProfile>::open(dir)
            .expect("open")
            .save(&profile)
            .expect("save");
        profile.id
    }

    fn context_in(dir: &std::path::Path) -> EditorContext {
        let store = EditorStore::open(dir).expect("open");
        store.load_data(None, None).expect("load").context
    }

    fn context() -> EditorContext {
        let dir = tempfile::tempdir().expect("tempdir");
        context_in(dir.path())
    }

    fn general_texts(form: &SessionForm, context: &EditorContext) -> Vec<String> {
        let view = super::super::general::view(
            &FieldView::new(form, &[]),
            context,
            "",
            &EditorIds::default(),
            None,
        );
        let mut texts = Texts::default();
        Probe::new(view).operate(&mut texts);
        texts.0
    }

    fn typography_edits() -> [TerminalEdit; 6] {
        [
            TerminalEdit::FontFamily(FontFamily::new("Fira Code")),
            TerminalEdit::FontSize("18".to_owned()),
            TerminalEdit::LineHeight("1.25".to_owned()),
            TerminalEdit::LetterSpacing("-0.5".to_owned()),
            TerminalEdit::BoldIsBright(Some(true)),
            TerminalEdit::BoldWeight(Some(false)),
        ]
    }

    #[test]
    fn each_typography_unit_is_set_and_cleared_on_every_terminal_session() {
        for kind in [
            ProtocolKind::Ssh,
            ProtocolKind::Telnet,
            ProtocolKind::Serial,
            ProtocolKind::LocalShell,
        ] {
            let untouched = blank_session(kind);
            let mut form = SessionForm::from_session(&untouched, FieldPolicy::default());
            for edit in typography_edits() {
                form.edit(Edit::Terminal(edit)).expect("edit");
            }
            let mut saved = untouched.clone();
            apply(&form, &mut saved);
            let terminal = &saved.terminal;
            assert_eq!(terminal.font_family.as_str(), "Fira Code", "{kind:?}");
            assert_eq!(
                (
                    terminal.font_size,
                    terminal.line_height,
                    terminal.letter_spacing
                ),
                (Some(18.0), Some(1.25), Some(-0.5)),
                "{kind:?}"
            );
            assert_eq!(
                (terminal.bold_is_bright, terminal.bold_uses_bold_weight),
                (Some(true), Some(false)),
                "{kind:?}"
            );

            let mut reopened = SessionForm::from_session(&saved, FieldPolicy::default());
            assert_eq!(
                reopened
                    .general()
                    .terminal
                    .typography()
                    .text(TypographyNumber::LineHeight),
                Some("1.25")
            );
            for field in [
                FieldId::TerminalFontFamily,
                FieldId::TerminalFontSize,
                FieldId::TerminalLineHeight,
                FieldId::TerminalLetterSpacing,
                FieldId::TerminalBoldIsBright,
                FieldId::TerminalBoldWeight,
            ] {
                reopened.edit(Edit::Inherit(field)).expect("reset");
            }
            apply(&reopened, &mut saved);
            assert_eq!(saved, untouched, "{kind:?}: a cleared unit is not stored");
            let written = toml::to_string(&saved.terminal).expect("write");
            assert!(
                !written.contains("font") && !written.contains("bold"),
                "{written}"
            );
        }
    }

    #[test]
    fn a_typography_number_outside_its_range_is_flagged_and_not_written() {
        for (edit, field, error, bad, good) in [
            (
                TerminalEdit::FontSize as fn(String) -> TerminalEdit,
                FieldId::TerminalFontSize,
                ErrorKind::FontSizeInvalid,
                "5",
                "72",
            ),
            (
                TerminalEdit::LineHeight,
                FieldId::TerminalLineHeight,
                ErrorKind::LineHeightInvalid,
                "2.5",
                "0.8",
            ),
            (
                TerminalEdit::LetterSpacing,
                FieldId::TerminalLetterSpacing,
                ErrorKind::LetterSpacingInvalid,
                "wide",
                "8",
            ),
        ] {
            let stored = blank_session(ProtocolKind::Ssh);
            let mut form = SessionForm::from_session(&stored, FieldPolicy::default());
            let flagged = |form: &SessionForm| {
                form.validate(&NoRefs)
                    .contains(&FormError::new(field, error))
            };
            assert!(!flagged(&form), "an inheriting unit is fine");

            for text in [bad, "", "NaN"] {
                form.edit(Edit::Terminal(edit(text.to_owned())))
                    .expect("edit");
                assert!(flagged(&form), "{field:?} {text:?}");
                let mut saved = stored.clone();
                apply(&form, &mut saved);
                assert_eq!(saved, stored, "{field:?} {text:?}: nothing is written");
            }
            form.edit(Edit::Terminal(edit(good.to_owned())))
                .expect("edit");
            assert!(!flagged(&form), "{field:?} {good}");
        }
    }

    #[test]
    fn the_typography_rows_name_where_the_inherited_value_comes_from() {
        let settings = transitus_core::settings::TypographySettings {
            terminal_font_size: 18.0,
            terminal_font_family: "Fira Code".to_owned(),
            ..Default::default()
        };
        let policy =
            FieldPolicy::default().with_baseline(transitus_core::profiles::PolicyBaseline {
                app_typography: Some(TypographyGroupSettings::of(&settings)),
                ..Default::default()
            });
        let context = context();
        let mut form = SessionForm::from_session(&blank_session(ProtocolKind::Ssh), policy);
        form.set_parents(context.parents.clone());

        let shown = general_texts(&form, &context);

        assert!(
            shown.contains(&strings::editor_inherited_caption(
                "18",
                &FieldSource::AppSettings
            )),
            "a built-in profile sets no typography, so Settings names the size: {shown:?}"
        );
        assert!(shown.contains(&strings::EDITOR_GROUP_TYPOGRAPHY.to_owned()));
        assert!(
            shown.contains(&strings::editor_inherited_caption(
                "Fira Code",
                &FieldSource::AppSettings
            )),
            "{shown:?}"
        );

        form.edit(Edit::Terminal(TerminalEdit::FontSize("20".to_owned())))
            .expect("edit");
        let set = general_texts(&form, &context);
        assert!(
            !set.contains(&strings::editor_inherited_caption(
                "18",
                &FieldSource::AppSettings
            )),
            "a set unit shows no caption"
        );
    }

    #[test]
    fn the_typography_group_is_only_on_terminal_sessions() {
        for (kind, has) in [
            (ProtocolKind::Ssh, true),
            (ProtocolKind::LocalShell, true),
            (ProtocolKind::Rdp, false),
            (ProtocolKind::Sftp, false),
        ] {
            let form = SessionForm::from_session(&blank_session(kind), FieldPolicy::default());
            let shown = general_texts(&form, &context());
            assert_eq!(
                shown.contains(&strings::EDITOR_LABEL_FONT_SIZE.to_owned()),
                has,
                "{kind:?}"
            );
        }
    }

    #[derive(Default)]
    struct Texts(Vec<String>);

    impl Operation for Texts {
        fn text(&mut self, _: Option<&Id>, _: Rectangle, text: &str) {
            self.0.push(text.to_owned());
        }

        fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
            operate(self);
        }
    }

    #[derive(Default)]
    struct Inputs(Vec<String>);

    impl Operation for Inputs {
        fn text_input(&mut self, _: Option<&Id>, _: Rectangle, state: &mut dyn TextInput) {
            self.0.push(state.text().to_owned());
        }

        fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
            operate(self);
        }
    }
}
