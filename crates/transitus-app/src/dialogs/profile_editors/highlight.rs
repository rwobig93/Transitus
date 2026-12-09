//! The highlight profile editor: an ordered list of rules (pattern, colors, style), a test box
//! that shows what the rules match in pasted sample text, and warnings about the size limits.
//!
//! # Stored rules and the engine
//!
//! A saved rule ([`transitus_core::model::HighlightRule`]) has a pattern, an enabled flag, two
//! optional colors and a style. The engine takes a different profile type; the conversion is
//! [`CompiledRules`], shared with the terminal sessions: only enabled rules are compiled and
//! **list order is the precedence**.
//!
//! # What the test box shows
//!
//! Every edit recompiles the enabled rules with the engine's own `compile`, so the errors are the
//! engine's: each bad rule is reported next to that rule, all at once. A profile with bad rules
//! cannot be saved, but the test box keeps working with the rules that are valid. Matches come
//! from `CompiledProfile::spans_in` line by line, like the terminal applies them (a match never
//! spans a line break). The sample is bounded ([`MAX_SAMPLE_LINES`], [`MAX_SAMPLE_LINE_BYTES`])
//! so a huge paste cannot stall the dialog.

use std::sync::LazyLock;

use iced::font::Weight;
use iced::widget::text::Span;
use iced::widget::tooltip::Position;
use iced::widget::{Column, column, container, rich_text, row, span, text, text_editor};
use iced::{Background, Color, Element, Font, Length};
use transitus_core::model::{
    HighlightColor, HighlightProfile, HighlightRole, HighlightRule, TextStyle,
};
use transitus_core::profiles::ProfileValidator;
use transitus_core::profiles::builtin::{self, BuiltinHighlight};
use transitus_term::highlight::{MAX_PATTERN_BYTES, MAX_RULES};
use transitus_term::osc::{ColorSlot, Palette};
use transitus_term::stored_rules::HighlightValidator;

use super::color_import;
use super::shell::ProfileEditor;
use crate::strings;
use crate::style;
use crate::theme::MONO_FONT;
use crate::widgets::color_field::swatch;
use crate::widgets::color_picker::color_picker;
use crate::widgets::key_check::key_check;
use crate::widgets::named_button::{tip, tip_element};
use crate::widgets::terminal::rules::{CompiledRules, ProfileFailure};
use crate::widgets::ui::ButtonKind;

/// Lines of the sample that are matched; the rest are ignored.
pub const MAX_SAMPLE_LINES: usize = 200;
/// Bytes of one sample line that are matched (cut on a character boundary).
pub const MAX_SAMPLE_LINE_BYTES: usize = 2048;
/// A count or length is warned about from this many percent of its limit.
const WARN_PERCENT: usize = 80;
const SAMPLE_HEIGHT: f32 = 110.0;
/// Wide enough for the longest color text, `role:warning`.
const COLOR_FIELD_WIDTH: f32 = 120.0;
/// Wide enough for a two-digit group number.
const GROUP_FIELD_WIDTH: f32 = 48.0;

/// The styles the editor offers. Strikethrough (also in the saved model) is kept as it is; the
/// engine does not draw it. Blink follows the terminal's blinking-text switch and the system's
/// reduced-motion setting, and the sample preview never blinks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StyleFlag {
    Bold,
    Italic,
    Underline,
    Blink,
}

impl StyleFlag {
    pub const ALL: [StyleFlag; 4] = [
        StyleFlag::Bold,
        StyleFlag::Italic,
        StyleFlag::Underline,
        StyleFlag::Blink,
    ];

    const fn flag(self) -> TextStyle {
        match self {
            StyleFlag::Bold => TextStyle::BOLD,
            StyleFlag::Italic => TextStyle::ITALIC,
            StyleFlag::Underline => TextStyle::UNDERLINE,
            StyleFlag::Blink => TextStyle::BLINK,
        }
    }
}

/// Which of a rule's two colors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ground {
    Foreground,
    Background,
}

/// One change made in the editor.
#[derive(Clone, Debug)]
pub enum Edit {
    AddRule,
    RemoveRule(usize),
    MoveUp(usize),
    MoveDown(usize),
    Pattern(usize, String),
    Enabled(usize, bool),
    /// The text of a color field; empty means no color.
    Color(usize, Ground, String),
    /// The text of the capture group field; empty means the whole match.
    Group(usize, String),
    Style(usize, StyleFlag, bool),
    Sample(text_editor::Action),
}

/// The text of a color field: `#rrggbb`, `ansi:N` (an ANSI palette color, 0-15) or
/// `role:success|warning|danger|info`, read ignoring letter case and surrounding spaces; empty
/// is no color.
struct ColorText;

impl ColorText {
    const ANSI: &'static str = "ansi:";
    const ROLE: &'static str = "role:";

    /// The color `text` names: `Ok(None)` when it is empty, `Err` when it is not a color.
    fn parse(text: &str) -> Result<Option<HighlightColor>, ()> {
        let text = text.trim();
        if text.is_empty() {
            return Ok(None);
        }
        let lower = text.to_ascii_lowercase();
        let color = if let Some(index) = lower.strip_prefix(Self::ANSI) {
            index
                .trim()
                .parse()
                .ok()
                .map(HighlightColor::Palette)
                .filter(|color| color.is_valid())
        } else if let Some(name) = lower.strip_prefix(Self::ROLE) {
            let name = name.trim();
            HighlightRole::ALL
                .into_iter()
                .find(|role| role.name() == name)
                .map(HighlightColor::Role)
        } else {
            color_import::parse_hex(text).map(HighlightColor::Rgb)
        };
        color.map(Some).ok_or(())
    }

    /// The text [`Self::parse`] reads back as `color`.
    fn format(color: Option<HighlightColor>) -> String {
        match color {
            None => String::new(),
            Some(HighlightColor::Rgb(rgb)) => color_import::format_hex(rgb),
            Some(HighlightColor::Palette(index)) => format!("{}{index}", Self::ANSI),
            Some(HighlightColor::Role(role)) => format!("{}{}", Self::ROLE, role.name()),
        }
    }

    /// How the editor shows `color`: a palette or role color with xterm's palette, since the
    /// terminal's own follows the session's color profile.
    fn preview(color: HighlightColor) -> Color {
        static XTERM: LazyLock<Palette> = LazyLock::new(Palette::default);
        let xterm = |index| {
            let rgb = XTERM.get(ColorSlot::Indexed(index));
            Color::from_rgb8(rgb.r, rgb.g, rgb.b)
        };
        match color {
            HighlightColor::Rgb(rgb) => Color::from_rgb8(rgb.r, rgb.g, rgb.b),
            HighlightColor::Palette(index) => xterm(index),
            HighlightColor::Role(role) => xterm(role.palette_index()),
        }
    }
}

/// A rule as being edited: the stored rule, and the text of its color and group fields (which
/// differs from the rule while a field holds something that is not valid).
#[derive(Clone, Debug, PartialEq)]
struct RuleDraft {
    rule: HighlightRule,
    fg_text: String,
    bg_text: String,
    group_text: String,
}

impl RuleDraft {
    fn new(rule: HighlightRule) -> Self {
        Self {
            fg_text: ColorText::format(rule.fg),
            bg_text: ColorText::format(rule.bg),
            group_text: Self::group_text(rule.group),
            rule,
        }
    }

    fn blank() -> Self {
        Self::new(HighlightRule {
            regex: String::new(),
            enabled: true,
            fg: None,
            bg: None,
            style: TextStyle::empty(),
            group: None,
        })
    }

    fn text_invalid(text: &str) -> bool {
        ColorText::parse(text).is_err()
    }

    fn has_invalid_color(&self) -> bool {
        Self::text_invalid(&self.fg_text) || Self::text_invalid(&self.bg_text)
    }

    /// The group a group field's text names: `Ok(None)` (the whole match) when it is empty,
    /// `Err` when it is not a number from 1 up. Whether the pattern has the group is the
    /// engine's check.
    fn parse_group(text: &str) -> Result<Option<u32>, ()> {
        let text = text.trim();
        if text.is_empty() {
            return Ok(None);
        }
        match text.parse::<u32>() {
            Ok(group) if group > 0 && text.bytes().all(|b| b.is_ascii_digit()) => Ok(Some(group)),
            _ => Err(()),
        }
    }

    fn group_text(group: Option<u32>) -> String {
        group.map(|group| group.to_string()).unwrap_or_default()
    }

    fn has_invalid_group(&self) -> bool {
        Self::parse_group(&self.group_text).is_err()
    }

    /// Whether the field texts are what `saved` reads back as.
    fn shows(&self, saved: &HighlightRule) -> bool {
        &self.rule == saved
            && self.fg_text == ColorText::format(saved.fg)
            && self.bg_text == ColorText::format(saved.bg)
            && self.group_text == Self::group_text(saved.group)
    }
}

/// Something the size limits say about the profile.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CostWarning {
    /// `count` of [`MAX_RULES`] rules are used.
    NearRuleLimit { count: usize },
    /// Rule `rule`'s pattern is `bytes` of [`MAX_PATTERN_BYTES`].
    LongPattern { rule: usize, bytes: usize },
}

/// One matched piece of a sample line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hit {
    pub start: usize,
    pub end: usize,
    /// The editor's rule (its position in the list).
    pub rule: usize,
}

/// A line of the sample and what matched in it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SampleLine {
    pub text: String,
    pub hits: Vec<Hit>,
}

/// What compiling the rules and running them over the sample found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Analysis {
    /// The engine's error for a rule, by position in the list.
    pub rule_errors: Vec<(usize, String)>,
    /// The profile as a whole cannot compile.
    pub profile_error: Option<ProfileFailure>,
    pub warnings: Vec<CostWarning>,
    pub lines: Vec<SampleLine>,
    /// Matches per rule.
    pub hit_counts: Vec<usize>,
}

impl Analysis {
    /// Whether the profile compiles, so it may be saved.
    #[cfg(test)]
    pub fn is_valid(&self) -> bool {
        self.rule_errors.is_empty() && self.profile_error.is_none()
    }

    pub fn error_of(&self, rule: usize) -> Option<&str> {
        self.rule_errors
            .iter()
            .find(|(index, _)| *index == rule)
            .map(|(_, message)| message.as_str())
    }

    pub fn total_hits(&self) -> usize {
        self.hit_counts.iter().sum()
    }
}

/// `text` cut to at most `max` bytes on a character boundary.
fn truncated(text: &str, max: usize) -> &str {
    if text.len() <= max {
        return text;
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// The warnings the limits give for `rules`.
pub fn cost_warnings(rules: &[HighlightRule]) -> Vec<CostWarning> {
    let mut warnings = Vec::new();
    let count = rules.len();
    if count <= MAX_RULES && count * 100 >= MAX_RULES * WARN_PERCENT {
        warnings.push(CostWarning::NearRuleLimit { count });
    }
    for (rule, stored) in rules.iter().enumerate() {
        let bytes = stored.regex.len();
        if bytes <= MAX_PATTERN_BYTES && bytes * 100 >= MAX_PATTERN_BYTES * WARN_PERCENT {
            warnings.push(CostWarning::LongPattern { rule, bytes });
        }
    }
    warnings
}

/// Compiles `rules` and runs them over `sample`.
pub fn analyze(rules: &[HighlightRule], sample: &str) -> Analysis {
    let mut analysis = Analysis {
        warnings: cost_warnings(rules),
        hit_counts: vec![0; rules.len()],
        ..Analysis::default()
    };
    // The test box keeps working with the rules that are valid.
    let CompiledRules {
        compiled,
        positions,
        rule_errors,
        failure,
    } = CompiledRules::new("", rules);
    analysis.rule_errors = rule_errors;
    analysis.profile_error = failure;
    for line in sample.lines().take(MAX_SAMPLE_LINES) {
        let line = truncated(line, MAX_SAMPLE_LINE_BYTES);
        let hits: Vec<Hit> = compiled
            .as_ref()
            .map(|compiled| {
                compiled
                    .spans_in(line)
                    .into_iter()
                    .filter_map(|span| {
                        positions.get(span.rule).map(|rule| Hit {
                            start: span.start,
                            end: span.end,
                            rule: *rule,
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();
        for hit in &hits {
            analysis.hit_counts[hit.rule] += 1;
        }
        analysis.lines.push(SampleLine {
            text: line.to_owned(),
            hits,
        });
    }
    analysis
}

pub struct HighlightEditor {
    saved: Vec<HighlightRule>,
    rules: Vec<RuleDraft>,
    sample: text_editor::Content,
    analysis: Analysis,
    /// What ships with the app about the profile, when it is a built-in: the editor is then
    /// read-only apart from the test box.
    builtin: Option<&'static BuiltinHighlight>,
}

impl HighlightEditor {
    #[cfg(test)]
    pub fn is_read_only(&self) -> bool {
        self.builtin.is_some()
    }

    #[cfg(test)]
    pub fn sample_text(&self) -> String {
        self.sample.text()
    }

    /// The note of rule `index` of a built-in profile.
    #[cfg(test)]
    pub fn note(&self, index: usize) -> Option<&str> {
        self.builtin?.notes.get(index).map(String::as_str)
    }

    fn stored_rules(&self) -> Vec<HighlightRule> {
        self.rules.iter().map(|draft| draft.rule.clone()).collect()
    }

    fn reanalyze(&mut self) {
        self.analysis = analyze(&self.stored_rules(), &self.sample.text());
    }

    #[cfg(test)]
    pub fn analysis(&self) -> &Analysis {
        &self.analysis
    }

    #[cfg(test)]
    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    #[cfg(test)]
    pub fn rule(&self, index: usize) -> &HighlightRule {
        &self.rules[index].rule
    }

    /// Sets the sample text (a paste, in the dialog).
    #[cfg(test)]
    pub fn set_sample(&mut self, text: &str) {
        self.sample = text_editor::Content::with_text(text);
        self.reanalyze();
    }

    fn set_color(&mut self, index: usize, ground: Ground, typed: String) {
        let Some(draft) = self.rules.get_mut(index) else {
            return;
        };
        let (text, slot) = match ground {
            Ground::Foreground => (&mut draft.fg_text, &mut draft.rule.fg),
            Ground::Background => (&mut draft.bg_text, &mut draft.rule.bg),
        };
        if let Ok(color) = ColorText::parse(&typed) {
            *slot = color;
        }
        *text = typed;
    }
}

impl ProfileEditor for HighlightEditor {
    type Profile = HighlightProfile;
    type Edit = Edit;

    fn new_profile_name() -> &'static str {
        strings::HIGHLIGHT_NEW_NAME
    }

    fn open(profile: &HighlightProfile) -> Self {
        let builtin = builtin::get(profile.id);
        let sample = builtin.map_or(strings::HIGHLIGHT_SAMPLE, |b| b.sample.as_str());
        let mut editor = Self {
            saved: profile.rules.clone(),
            rules: profile.rules.iter().cloned().map(RuleDraft::new).collect(),
            sample: text_editor::Content::with_text(sample),
            analysis: Analysis::default(),
            builtin,
        };
        editor.reanalyze();
        editor
    }

    fn edits_when_read_only(edit: &Edit) -> bool {
        matches!(edit, Edit::Sample(_))
    }

    fn edit(&mut self, edit: Edit) {
        match edit {
            Edit::AddRule => {
                if self.rules.len() < MAX_RULES {
                    self.rules.push(RuleDraft::blank());
                }
            }
            Edit::RemoveRule(index) => {
                if index < self.rules.len() {
                    self.rules.remove(index);
                }
            }
            Edit::MoveUp(index) => {
                if index > 0 && index < self.rules.len() {
                    self.rules.swap(index, index - 1);
                }
            }
            Edit::MoveDown(index) => {
                if index + 1 < self.rules.len() {
                    self.rules.swap(index, index + 1);
                }
            }
            Edit::Pattern(index, pattern) => {
                if let Some(draft) = self.rules.get_mut(index) {
                    draft.rule.regex = pattern;
                }
            }
            Edit::Enabled(index, enabled) => {
                if let Some(draft) = self.rules.get_mut(index) {
                    draft.rule.enabled = enabled;
                }
            }
            Edit::Color(index, ground, typed) => self.set_color(index, ground, typed),
            Edit::Group(index, typed) => {
                if let Some(draft) = self.rules.get_mut(index) {
                    if let Ok(group) = RuleDraft::parse_group(&typed) {
                        draft.rule.group = group;
                    }
                    draft.group_text = typed;
                }
            }
            Edit::Style(index, flag, on) => {
                if let Some(draft) = self.rules.get_mut(index) {
                    draft.rule.style.set(flag.flag(), on);
                }
            }
            Edit::Sample(action) => {
                self.sample.perform(action);
            }
        }
        self.reanalyze();
    }

    fn build(&self, base: &HighlightProfile) -> Result<HighlightProfile, Vec<String>> {
        let mut problems = Vec::new();
        for (index, draft) in self.rules.iter().enumerate() {
            if draft.has_invalid_color() {
                problems.push(strings::highlight_invalid_color(index));
            }
            if draft.has_invalid_group() {
                problems.push(strings::highlight_invalid_group(index));
            }
        }
        match &self.analysis.profile_error {
            Some(ProfileFailure::TooManyRules { count }) => {
                problems.push(strings::highlight_too_many_rules(*count));
            }
            Some(ProfileFailure::Engine(message)) => {
                problems.push(strings::highlight_engine_error(message));
            }
            None => {}
        }
        for (index, message) in &self.analysis.rule_errors {
            problems.push(strings::highlight_rule_error(*index, message));
        }
        if !problems.is_empty() {
            return Err(problems);
        }
        let mut profile = base.clone();
        profile.rules = self.stored_rules();
        Ok(profile)
    }

    fn validator() -> &'static dyn ProfileValidator<Self::Profile> {
        &HighlightValidator
    }

    fn is_dirty(&self) -> bool {
        let unchanged = self.rules.len() == self.saved.len()
            && self
                .rules
                .iter()
                .zip(&self.saved)
                .all(|(draft, saved)| draft.shows(saved));
        !unchanged
    }

    fn mark_saved(&mut self, saved: &HighlightProfile) {
        self.saved = saved.rules.clone();
        // Typed color text is shown in its canonical form, so it reads as clean.
        self.rules = saved.rules.iter().cloned().map(RuleDraft::new).collect();
    }

    fn view(&self) -> Element<'_, Edit> {
        let count = self.rules.len();
        let mut content =
            column![text(strings::highlight_rule_count(count, MAX_RULES))].spacing(10);
        content = content.push(
            text(strings::HIGHLIGHT_ORDER_NOTE)
                .size(style::TEXT_SM)
                .style(crate::theme::secondary_text),
        );
        for warning in &self.analysis.warnings {
            content =
                content.push(text(strings::highlight_cost_warning(*warning)).style(text::warning));
        }
        match &self.analysis.profile_error {
            Some(ProfileFailure::TooManyRules { count }) => {
                content = content
                    .push(text(strings::highlight_too_many_rules(*count)).style(text::danger));
            }
            Some(ProfileFailure::Engine(message)) => {
                content = content
                    .push(text(strings::highlight_engine_error(message)).style(text::danger));
            }
            None => {}
        }

        let mut rules = Column::new().spacing(8);
        for (index, draft) in self.rules.iter().enumerate() {
            rules = rules.push(match self.builtin {
                Some(builtin) => self.read_only_rule_view(index, draft, builtin),
                None => self.rule_view(index, draft),
            });
        }
        content = content.push(rules);
        if self.builtin.is_none() {
            content = content.push(
                ButtonKind::Secondary
                    .button(strings::HIGHLIGHT_ADD_RULE)
                    .on_press_maybe((count < MAX_RULES).then_some(Edit::AddRule)),
            );
        }
        content.push(self.test_view()).into()
    }
}

impl HighlightEditor {
    /// A rule of a built-in profile: what it matches, how it looks, its role and its note, with
    /// nothing to change.
    fn read_only_rule_view<'a>(
        &'a self,
        index: usize,
        draft: &'a RuleDraft,
        builtin: &'a BuiltinHighlight,
    ) -> Element<'a, Edit> {
        let rule = &draft.rule;
        let chip = rich_text([rule_chip(rule)]).font(MONO_FONT);
        let mut top = row![
            text(strings::highlight_enabled_marker(rule.enabled)),
            text(&rule.regex).font(MONO_FONT).width(Length::Fill),
            chip,
        ]
        .spacing(8)
        .align_y(iced::Alignment::Center);
        if let Some(role) = builtin.roles.get(index) {
            top = top.push(text(strings::highlight_role_label(role.name())).size(style::TEXT_SM));
        }
        top = top.push(
            text(strings::highlight_hits(
                self.analysis.hit_counts.get(index).copied().unwrap_or(0),
            ))
            .size(style::TEXT_SM)
            .style(crate::theme::secondary_text),
        );
        let mut cell = column![top].spacing(4);
        if let Some(note) = builtin.notes.get(index).filter(|note| !note.is_empty()) {
            cell = cell.push(
                text(note)
                    .size(style::TEXT_SM)
                    .style(crate::theme::secondary_text),
            );
        }
        container(cell)
            .padding(8)
            .width(Length::Fill)
            .style(style::card)
            .into()
    }

    fn rule_view<'a>(&'a self, index: usize, draft: &'a RuleDraft) -> Element<'a, Edit> {
        let count = self.rules.len();
        let first = row![
            key_check(draft.rule.enabled)
                .label(strings::HIGHLIGHT_ENABLED)
                .on_toggle(move |on| Edit::Enabled(index, on)),
            style::text_field(strings::HIGHLIGHT_PLACEHOLDER_PATTERN, &draft.rule.regex)
                .on_input(move |pattern| Edit::Pattern(index, pattern))
                .font(MONO_FONT),
            ButtonKind::Secondary
                .button(strings::HIGHLIGHT_MOVE_UP)
                .on_press_maybe((index > 0).then_some(Edit::MoveUp(index))),
            ButtonKind::Secondary
                .button(strings::HIGHLIGHT_MOVE_DOWN)
                .on_press_maybe((index + 1 < count).then_some(Edit::MoveDown(index))),
            ButtonKind::Danger
                .button(strings::HIGHLIGHT_REMOVE)
                .on_press(Edit::RemoveRule(index)),
        ]
        .spacing(8)
        .align_y(iced::Alignment::Center);

        let color_field = |ground: Ground, label: &'static str, value: &'a str| {
            let color = ColorText::parse(value).ok().flatten();
            let shown = color.map(ColorText::preview);
            let mut chip = swatch(shown.unwrap_or(Color::TRANSPARENT));
            if color.is_some_and(|color| color.palette_index().is_some()) {
                chip = tip(
                    chip,
                    tip_element(strings::HIGHLIGHT_COLOR_FOLLOWS_PROFILE),
                    Position::Top,
                );
            }
            let input = tip(
                style::text_field(strings::HIGHLIGHT_PLACEHOLDER_COLOR, value)
                    .on_input(move |typed| Edit::Color(index, ground, typed))
                    .width(COLOR_FIELD_WIDTH),
                tip_element(strings::HIGHLIGHT_COLOR_HINT),
                Position::Top,
            );
            let field = row![chip, text(label), input]
                .spacing(6)
                .align_y(iced::Alignment::Center);
            color_picker(
                field,
                shown.unwrap_or(Color::from_rgb(0.5, 0.5, 0.5)),
                move |rgb| Edit::Color(index, ground, color_import::format_hex(rgb)),
            )
        };
        let mut second = row![
            color_field(
                Ground::Foreground,
                strings::HIGHLIGHT_FOREGROUND,
                &draft.fg_text
            ),
            color_field(
                Ground::Background,
                strings::HIGHLIGHT_BACKGROUND,
                &draft.bg_text
            ),
            tip(
                row![
                    text(strings::HIGHLIGHT_GROUP),
                    style::text_field(strings::HIGHLIGHT_PLACEHOLDER_GROUP, &draft.group_text)
                        .on_input(move |typed| Edit::Group(index, typed))
                        .width(GROUP_FIELD_WIDTH),
                ]
                .spacing(6)
                .align_y(iced::Alignment::Center),
                tip_element(strings::HIGHLIGHT_GROUP_TIP),
                Position::Top,
            ),
        ]
        .spacing(16)
        .align_y(iced::Alignment::Center);
        for flag in StyleFlag::ALL {
            second = second.push(
                key_check(draft.rule.style.contains(flag.flag()))
                    .label(strings::highlight_style_label(flag))
                    .on_toggle(move |on| Edit::Style(index, flag, on)),
            );
        }
        second = second.push(
            text(strings::highlight_hits(
                self.analysis.hit_counts.get(index).copied().unwrap_or(0),
            ))
            .size(style::TEXT_SM)
            .style(crate::theme::secondary_text),
        );
        // The colors, the group and four style checks do not fit one line in the narrowest
        // profiles window.
        let second = second.wrap().vertical_spacing(4);

        let mut cell = column![first, second].spacing(4);
        if draft.has_invalid_color() {
            cell = cell.push(
                text(strings::HIGHLIGHT_COLOR_INVALID)
                    .size(style::TEXT_SM)
                    .style(text::danger),
            );
        }
        if draft.has_invalid_group() {
            cell = cell.push(
                text(strings::HIGHLIGHT_GROUP_INVALID)
                    .size(style::TEXT_SM)
                    .style(text::danger),
            );
        }
        if let Some(error) = self.analysis.error_of(index) {
            cell = cell.push(
                text(strings::highlight_rule_error(index, error))
                    .size(style::TEXT_SM)
                    .style(text::danger),
            );
        }
        container(cell)
            .padding(8)
            .width(Length::Fill)
            .style(style::card)
            .into()
    }

    fn test_view(&self) -> Element<'_, Edit> {
        let input = text_editor(&self.sample)
            .placeholder(strings::HIGHLIGHT_SAMPLE_PLACEHOLDER)
            .on_action(Edit::Sample)
            .style(style::text_editor)
            .font(MONO_FONT)
            .height(SAMPLE_HEIGHT);
        let mut lines = Column::new();
        for line in &self.analysis.lines {
            lines = lines.push(
                rich_text(line_spans(line, &self.rules))
                    .font(MONO_FONT)
                    .size(14),
            );
        }
        column![
            text(strings::HIGHLIGHT_TEST_TITLE),
            input,
            text(strings::highlight_matches(
                self.analysis.total_hits(),
                self.analysis.lines.len()
            ))
            .size(style::TEXT_SM)
            .style(crate::theme::secondary_text),
            container(style::scroll_form(lines).width(Length::Fill))
                .padding(8)
                .max_height(SAMPLE_HEIGHT)
                .width(Length::Fill)
                .style(style::card),
        ]
        .spacing(6)
        .into()
    }
}

/// `piece` with the colors and style of `rule`.
fn styled<'a>(mut piece: Span<'a, (), Font>, rule: &HighlightRule) -> Span<'a, (), Font> {
    if let Some(fg) = rule.fg {
        piece = piece.color(ColorText::preview(fg));
    }
    if let Some(bg) = rule.bg {
        piece = piece.background(Background::Color(ColorText::preview(bg)));
    }
    if rule.style.contains(TextStyle::BOLD) {
        piece = piece.font(Font {
            weight: Weight::Bold,
            ..MONO_FONT
        });
    }
    piece.underline(rule.style.contains(TextStyle::UNDERLINE))
}

/// The colour chip of a read-only rule: a fixed word drawn the way the rule draws its matches.
fn rule_chip(rule: &HighlightRule) -> Span<'static, (), Font> {
    styled(span(strings::HIGHLIGHT_CHIP_TEXT), rule)
}

/// The pieces of `line`: plain text and each match with its rule's colors and style.
fn line_spans<'a>(line: &'a SampleLine, rules: &[RuleDraft]) -> Vec<Span<'a, (), Font>> {
    let mut spans = Vec::new();
    let mut at = 0;
    let piece = |from: usize, to: usize| line.text.get(from..to).unwrap_or_default();
    for hit in &line.hits {
        if hit.start > at {
            spans.push(span(piece(at, hit.start)));
        }
        let marked = span(piece(hit.start, hit.end));
        spans.push(match rules.get(hit.rule) {
            Some(draft) => styled(marked, &draft.rule),
            None => marked,
        });
        at = hit.end;
    }
    if at < line.text.len() || line.text.is_empty() {
        spans.push(span(piece(at, line.text.len())));
    }
    spans
}

#[cfg(test)]
mod tests {
    use super::super::kind::ProfileKind;
    use super::super::shell::{Problem as ShellProblem, save_new_after};
    use super::*;
    use transitus_core::model::Rgb;

    fn rule(regex: &str) -> HighlightRule {
        HighlightRule {
            regex: regex.to_owned(),
            enabled: true,
            fg: Some(Rgb { r: 255, g: 0, b: 0 }.into()),
            bg: None,
            style: TextStyle::BOLD,
            group: None,
        }
    }

    fn editor_with(rules: Vec<HighlightRule>) -> HighlightEditor {
        let mut profile = HighlightProfile::blank("Test".to_owned());
        profile.rules = rules;
        HighlightEditor::open(&profile)
    }

    fn matched(line: &SampleLine) -> Vec<&str> {
        line.hits
            .iter()
            .map(|h| &line.text[h.start..h.end])
            .collect()
    }

    #[test]
    fn saving_an_invalid_regex_is_refused_like_the_api_refuses_it() {
        let (problems, stored) = save_new_after::<HighlightEditor>(vec![
            Edit::AddRule,
            Edit::Pattern(0, "(bad".to_owned()),
        ]);

        assert!(
            matches!(&problems[..], [ShellProblem::Editor(text)] if text.starts_with("Rule 1: ")),
            "{problems:?}"
        );
        assert_eq!(stored, 0);
        let mut profile = HighlightProfile::blank("p".to_owned());
        profile.rules = vec![rule("(bad")];
        let api = HighlightEditor::validator()
            .validate(&profile)
            .expect_err("refused");
        assert!(api[0].starts_with("rule 1: "), "{api:?}");
    }

    #[test]
    fn a_valid_pattern_highlights_its_matches_in_the_sample() {
        let mut editor = editor_with(vec![rule("ERROR|WARN")]);

        editor.set_sample("ok\nERROR one\nWARN two and ERROR three");

        let lines = &editor.analysis().lines;
        assert_eq!(lines.len(), 3);
        assert!(lines[0].hits.is_empty());
        assert_eq!(matched(&lines[1]), ["ERROR"]);
        assert_eq!(matched(&lines[2]), ["WARN", "ERROR"]);
        assert_eq!(editor.analysis().hit_counts, [3]);
        assert!(editor.analysis().is_valid());
    }

    #[test]
    fn an_invalid_pattern_shows_the_engines_error_without_breaking_the_test_box() {
        let mut editor = editor_with(vec![rule("ERROR"), rule("(unclosed"), rule("WARN")]);

        editor.set_sample("ERROR WARN");

        let analysis = editor.analysis();
        assert!(!analysis.is_valid());
        assert_eq!(analysis.rule_errors.len(), 1);
        assert_eq!(analysis.rule_errors[0].0, 1, "the bad rule is the second");
        assert!(!analysis.rule_errors[0].1.is_empty());
        assert_eq!(
            matched(&analysis.lines[0]),
            ["ERROR", "WARN"],
            "the valid rules still match"
        );
        assert_eq!(analysis.hit_counts, [1, 0, 1]);
    }

    #[test]
    fn every_bad_rule_is_reported_at_once_and_an_empty_pattern_is_bad() {
        let editor = editor_with(vec![rule(""), rule("[a-"), rule("fine")]);

        let bad: Vec<usize> = editor
            .analysis()
            .rule_errors
            .iter()
            .map(|(i, _)| *i)
            .collect();

        assert_eq!(bad, [0, 1]);
    }

    #[test]
    fn a_disabled_rule_is_neither_compiled_nor_matched() {
        let mut disabled = rule("(broken");
        disabled.enabled = false;
        let mut off = rule("ERROR");
        off.enabled = false;
        let mut editor = editor_with(vec![disabled, off, rule("WARN")]);

        editor.set_sample("ERROR WARN");

        assert!(editor.analysis().is_valid());
        assert_eq!(matched(&editor.analysis().lines[0]), ["WARN"]);
    }

    #[test]
    fn a_pattern_using_unsupported_syntax_is_an_error_not_a_crash() {
        // The engine has no backreferences or look-around.
        let editor = editor_with(vec![rule(r"(a)\1"), rule("(?=x)y")]);

        assert_eq!(editor.analysis().rule_errors.len(), 2);
    }

    #[test]
    fn earlier_rules_win_overlaps_so_reordering_changes_the_result() {
        let mut editor = editor_with(vec![rule("ERR"), rule("ERROR")]);
        editor.set_sample("ERROR");
        // The engine keeps the earlier rule's match whole and trims the later one around it.
        assert_eq!(matched(&editor.analysis().lines[0]), ["ERR", "OR"]);
        assert_eq!(editor.analysis().lines[0].hits[0].rule, 0);
        assert_eq!(editor.analysis().lines[0].hits[1].rule, 1);

        editor.edit(Edit::MoveUp(1));

        assert_eq!(editor.rule(0).regex, "ERROR");
        assert_eq!(matched(&editor.analysis().lines[0]), ["ERROR"]);
    }

    #[test]
    fn rules_are_added_removed_and_moved_within_bounds() {
        let mut editor = editor_with(vec![rule("a"), rule("b")]);

        editor.edit(Edit::AddRule);
        assert_eq!(editor.rule_count(), 3);
        editor.edit(Edit::MoveUp(0));
        editor.edit(Edit::MoveDown(2));
        editor.edit(Edit::MoveUp(99));
        editor.edit(Edit::RemoveRule(99));
        assert_eq!(editor.rule(0).regex, "a", "out of range moves do nothing");
        editor.edit(Edit::RemoveRule(1));

        let order: Vec<&str> = (0..editor.rule_count())
            .map(|i| editor.rule(i).regex.as_str())
            .collect();
        assert_eq!(order, ["a", ""]);
    }

    #[test]
    fn a_rules_fields_are_edited_in_place() {
        let mut editor = editor_with(vec![rule("x")]);

        editor.edit(Edit::Pattern(0, "y+".to_owned()));
        editor.edit(Edit::Enabled(0, false));
        editor.edit(Edit::Color(0, Ground::Foreground, "#00ff00".to_owned()));
        editor.edit(Edit::Color(0, Ground::Background, "#101010".to_owned()));
        editor.edit(Edit::Style(0, StyleFlag::Underline, true));
        editor.edit(Edit::Style(0, StyleFlag::Bold, false));

        let edited = editor.rule(0);
        assert_eq!(edited.regex, "y+");
        assert!(!edited.enabled);
        assert_eq!(edited.fg, Some(Rgb { r: 0, g: 255, b: 0 }.into()));
        assert_eq!(
            edited.bg,
            Some(
                Rgb {
                    r: 16,
                    g: 16,
                    b: 16
                }
                .into()
            )
        );
        assert_eq!(edited.style, TextStyle::UNDERLINE);
    }

    #[test]
    fn styles_the_editor_does_not_offer_are_kept() {
        let mut stored = rule("x");
        stored.style = TextStyle::BOLD | TextStyle::STRIKETHROUGH | TextStyle::BLINK;
        let mut editor = editor_with(vec![stored]);

        editor.edit(Edit::Style(0, StyleFlag::Bold, false));

        assert_eq!(
            editor.rule(0).style,
            TextStyle::STRIKETHROUGH | TextStyle::BLINK
        );
    }

    #[test]
    fn blink_is_set_and_cleared_and_leaves_the_other_styles_alone() {
        let mut stored = rule("x");
        stored.style = TextStyle::BOLD | TextStyle::STRIKETHROUGH;
        let mut editor = editor_with(vec![stored]);

        editor.edit(Edit::Style(0, StyleFlag::Blink, true));
        assert_eq!(
            editor.rule(0).style,
            TextStyle::BOLD | TextStyle::STRIKETHROUGH | TextStyle::BLINK
        );
        let built = editor
            .build(&HighlightProfile::blank("Test".to_owned()))
            .expect("valid");
        assert_eq!(
            built.rules[0].style,
            TextStyle::BOLD | TextStyle::STRIKETHROUGH | TextStyle::BLINK,
            "the built profile carries it"
        );

        editor.edit(Edit::Style(0, StyleFlag::Blink, false));
        assert_eq!(
            editor.rule(0).style,
            TextStyle::BOLD | TextStyle::STRIKETHROUGH
        );
    }

    #[test]
    fn an_empty_color_field_clears_the_color_and_a_bad_one_blocks_the_save() {
        let mut editor = editor_with(vec![rule("x")]);
        let base = HighlightProfile::blank("Test".to_owned());

        editor.edit(Edit::Color(0, Ground::Foreground, String::new()));
        assert_eq!(editor.rule(0).fg, None);
        assert!(editor.build(&base).is_ok());

        editor.edit(Edit::Color(0, Ground::Foreground, "#12".to_owned()));
        assert_eq!(editor.rule(0).fg, None, "keeps the last valid value");
        assert_eq!(editor.build(&base).expect_err("blocked").len(), 1);
    }

    #[test]
    fn color_text_reads_hex_palette_and_role_forms_and_writes_them_back() {
        let red = HighlightColor::Rgb(Rgb { r: 255, g: 0, b: 0 });
        let cases: [(&str, Result<Option<HighlightColor>, ()>); 12] = [
            ("#FF0000", Ok(Some(red))),
            ("ansi:3", Ok(Some(HighlightColor::Palette(3)))),
            (" ANSI: 15 ", Ok(Some(HighlightColor::Palette(15)))),
            (
                "role:Danger",
                Ok(Some(HighlightColor::Role(HighlightRole::Danger))),
            ),
            (
                "  role:info",
                Ok(Some(HighlightColor::Role(HighlightRole::Info))),
            ),
            ("", Ok(None)),
            ("   ", Ok(None)),
            ("ansi:16", Err(())),
            ("ansi:", Err(())),
            ("ansi:-1", Err(())),
            ("role:nope", Err(())),
            ("red", Err(())),
        ];
        for (typed, expected) in cases {
            assert_eq!(ColorText::parse(typed), expected, "{typed:?}");
        }

        for color in [
            red,
            HighlightColor::Palette(0),
            HighlightColor::Palette(12),
            HighlightColor::Role(HighlightRole::Success),
            HighlightColor::Role(HighlightRole::Warning),
        ] {
            let text = ColorText::format(Some(color));
            assert_eq!(ColorText::parse(&text), Ok(Some(color)), "{text}");
        }
        assert_eq!(ColorText::format(Some(red)), "#ff0000");
        assert_eq!(
            ColorText::format(Some(HighlightColor::Palette(3))),
            "ansi:3"
        );
        assert_eq!(
            ColorText::format(Some(HighlightColor::Role(HighlightRole::Danger))),
            "role:danger"
        );
        assert_eq!(ColorText::format(None), "");
    }

    #[test]
    fn palette_and_role_colors_preview_with_the_xterm_palette() {
        let xterm = Palette::default();
        let slot = |index| {
            let rgb = xterm.get(ColorSlot::Indexed(index));
            Color::from_rgb8(rgb.r, rgb.g, rgb.b)
        };

        assert_eq!(ColorText::preview(HighlightColor::Palette(9)), slot(9));
        assert_eq!(
            ColorText::preview(HighlightColor::Role(HighlightRole::Danger)),
            slot(1)
        );
        assert_eq!(
            ColorText::preview(HighlightColor::Rgb(Rgb { r: 1, g: 2, b: 3 })),
            Color::from_rgb8(1, 2, 3)
        );
    }

    #[test]
    fn group_text_is_empty_or_a_number_from_one() {
        let cases: [(&str, Result<Option<u32>, ()>); 9] = [
            ("", Ok(None)),
            ("  ", Ok(None)),
            ("1", Ok(Some(1))),
            (" 2 ", Ok(Some(2))),
            ("99", Ok(Some(99))),
            ("0", Err(())),
            ("abc", Err(())),
            ("-1", Err(())),
            ("+1", Err(())),
        ];
        for (typed, expected) in cases {
            assert_eq!(RuleDraft::parse_group(typed), expected, "{typed:?}");
        }
        assert_eq!(RuleDraft::group_text(Some(3)), "3");
        assert_eq!(RuleDraft::group_text(None), "");
    }

    #[test]
    fn a_group_is_saved_reopened_and_tracked_and_colours_only_its_span() {
        let mut editor = editor_with(vec![rule(r"(\w+)=(\d+)")]);
        editor.set_sample("mtu=1500");
        let base = HighlightProfile::blank("Test".to_owned());

        editor.edit(Edit::Group(0, "2".to_owned()));
        assert!(editor.is_dirty());
        assert_eq!(matched(&editor.analysis().lines[0]), ["1500"]);
        let built = editor.build(&base).expect("valid");
        assert_eq!(built.rules[0].group, Some(2));

        let mut reopened = HighlightEditor::open(&built);
        assert!(!reopened.is_dirty());
        assert_eq!(reopened.rules[0].group_text, "2");
        reopened.edit(Edit::Group(0, String::new()));
        assert!(reopened.is_dirty());
        reopened.set_sample("mtu=1500");
        assert_eq!(matched(&reopened.analysis().lines[0]), ["mtu=1500"]);

        reopened.edit(Edit::Group(0, "0".to_owned()));
        assert_eq!(reopened.rule(0).group, None, "keeps the last valid value");
        let problems = reopened.build(&base).expect_err("blocked");
        assert_eq!(problems, [strings::highlight_invalid_group(0)]);
    }

    #[test]
    fn a_group_the_pattern_lacks_shows_the_engine_message_on_its_row_and_blocks_the_save() {
        let mut editor = editor_with(vec![rule("ok"), rule(r"(a)")]);
        editor.edit(Edit::Group(1, "3".to_owned()));

        let error = editor.analysis().error_of(1).expect("rule 2 error");
        assert_eq!(error, "group 3 does not exist, the pattern has 1 group");
        assert_eq!(editor.analysis().error_of(0), None);
        let problems = editor
            .build(&HighlightProfile::blank("Test".to_owned()))
            .expect_err("blocked");
        assert_eq!(problems, [strings::highlight_rule_error(1, error)]);
        drop(editor.view());
    }

    #[test]
    fn a_stored_palette_rule_stays_clean_and_a_role_typed_over_it_is_saved() {
        let mut stored = rule("x");
        stored.fg = Some(HighlightColor::Palette(9));
        stored.bg = Some(HighlightColor::Role(HighlightRole::Warning));
        let mut editor = editor_with(vec![stored.clone()]);
        let base = HighlightProfile::blank("Test".to_owned());

        assert!(!editor.is_dirty(), "opening shows the stored text back");
        assert_eq!(editor.build(&base).expect("valid").rules, [stored.clone()]);

        editor.edit(Edit::Color(0, Ground::Foreground, "Role:Danger".to_owned()));
        assert!(editor.is_dirty());
        let built = editor.build(&base).expect("valid");
        assert_eq!(
            built.rules[0].fg,
            Some(HighlightColor::Role(HighlightRole::Danger))
        );
        assert_eq!(built.rules[0].bg, stored.bg);
        editor.mark_saved(&built);
        assert!(!editor.is_dirty());
        assert_eq!(editor.rules[0].fg_text, "role:danger");

        editor.edit(Edit::Color(0, Ground::Background, "ansi:16".to_owned()));
        assert_eq!(editor.rule(0).bg, stored.bg, "keeps the last valid value");
        assert_eq!(editor.build(&base).expect_err("blocked").len(), 1);
    }

    #[test]
    fn a_profile_with_a_bad_rule_cannot_be_built_and_names_the_rule() {
        let editor = editor_with(vec![rule("ok"), rule("(bad")]);
        let base = HighlightProfile::blank("Test".to_owned());

        let problems = editor.build(&base).expect_err("blocked");

        assert_eq!(problems.len(), 1);
        assert!(problems[0].contains('2'), "{problems:?}");
    }

    #[test]
    fn building_keeps_the_order_and_every_field() {
        let mut editor = editor_with(vec![rule("a"), rule("b")]);
        editor.edit(Edit::Enabled(0, false));
        editor.edit(Edit::MoveDown(0));
        let base = HighlightProfile::blank("Test".to_owned());

        let built = editor.build(&base).expect("valid");

        assert_eq!(built.id, base.id);
        let order: Vec<(&str, bool)> = built
            .rules
            .iter()
            .map(|r| (r.regex.as_str(), r.enabled))
            .collect();
        assert_eq!(order, [("b", true), ("a", false)]);
    }

    #[test]
    fn the_rule_count_warning_starts_at_eighty_percent_of_the_limit() {
        let below = vec![rule("x"); MAX_RULES * WARN_PERCENT / 100 - 1];
        let at = vec![rule("x"); MAX_RULES * WARN_PERCENT / 100 + 1];
        let full = vec![rule("x"); MAX_RULES];

        assert!(cost_warnings(&below).is_empty());
        assert_eq!(
            cost_warnings(&at),
            [CostWarning::NearRuleLimit { count: at.len() }]
        );
        assert_eq!(
            cost_warnings(&full),
            [CostWarning::NearRuleLimit { count: MAX_RULES }]
        );
    }

    #[test]
    fn more_rules_than_the_engine_allows_is_an_error_and_adding_stops_at_the_limit() {
        let mut editor = editor_with(vec![rule("x"); MAX_RULES]);
        assert!(editor.analysis().is_valid());

        editor.edit(Edit::AddRule);
        assert_eq!(editor.rule_count(), MAX_RULES, "the limit stops adding");

        // A stored profile over the limit (edited by hand) opens with the error.
        let over = editor_with(vec![rule("x"); MAX_RULES + 1]);
        assert_eq!(
            over.analysis().profile_error,
            Some(ProfileFailure::TooManyRules {
                count: MAX_RULES + 1
            })
        );
        assert!(
            over.build(&HighlightProfile::blank("T".to_owned()))
                .is_err(),
            "and cannot be saved"
        );
    }

    #[test]
    fn a_pattern_near_or_over_the_length_limit_is_warned_or_rejected() {
        let long = "a".repeat(MAX_PATTERN_BYTES * WARN_PERCENT / 100 + 1);
        let too_long = "a".repeat(MAX_PATTERN_BYTES + 1);

        let near = editor_with(vec![rule(&long)]);
        assert_eq!(
            near.analysis().warnings,
            [CostWarning::LongPattern {
                rule: 0,
                bytes: long.len()
            }]
        );
        assert!(near.analysis().is_valid());

        let over = editor_with(vec![rule(&too_long)]);
        assert!(!over.analysis().is_valid());
    }

    #[test]
    fn the_sample_is_bounded_in_lines_and_line_length() {
        let mut editor = editor_with(vec![rule("x")]);
        let many = "x\n".repeat(MAX_SAMPLE_LINES + 50);
        editor.set_sample(&many);
        assert_eq!(editor.analysis().lines.len(), MAX_SAMPLE_LINES);

        let wide = format!("{}é", "x".repeat(MAX_SAMPLE_LINE_BYTES - 1));
        editor.set_sample(&wide);
        let line = &editor.analysis().lines[0];
        assert!(line.text.len() <= MAX_SAMPLE_LINE_BYTES);
        assert!(line.text.is_char_boundary(line.text.len()));
    }

    #[test]
    fn a_regex_that_could_blow_up_stays_bounded() {
        // Nested repetition compiles to a large machine; the engine's size limits turn it into
        // an error rather than exhausting memory.
        let editor = editor_with(vec![rule("((a{100}){100}){100}")]);

        assert!(!editor.analysis().is_valid());
    }

    #[test]
    fn saving_and_editing_track_dirtiness() {
        let mut editor = editor_with(vec![rule("a")]);
        assert!(!editor.is_dirty());

        editor.edit(Edit::Pattern(0, "b".to_owned()));
        assert!(editor.is_dirty());
        editor.edit(Edit::Pattern(0, "a".to_owned()));
        assert!(!editor.is_dirty(), "putting it back is no change");

        editor.edit(Edit::AddRule);
        assert!(editor.is_dirty());
        let base = HighlightProfile::blank("T".to_owned());
        let mut built = base.clone();
        built.rules = vec![rule("a"), RuleDraft::blank().rule];
        editor.mark_saved(&built);
        assert!(!editor.is_dirty());
    }

    #[test]
    fn the_bundled_reference_profile_style_of_rules_compiles_in_the_test_box() {
        // A realistic set: interface state, errors and addresses.
        let editor = editor_with(vec![
            rule(r"\b(up|down)\b"),
            rule(r"(?i)\b(error|fail(ed|ure)?)\b"),
            rule(r"\b\d{1,3}(\.\d{1,3}){3}\b"),
        ]);

        assert!(editor.analysis().is_valid());
    }

    #[test]
    fn the_view_builds_with_errors_matches_and_warnings() {
        let mut editor = editor_with(vec![rule("ERROR"), rule("(bad"), rule("é")]);
        editor.set_sample("ERROR é\n\nplain");
        editor.edit(Edit::Color(0, Ground::Background, "zz".to_owned()));
        editor.edit(Edit::Color(2, Ground::Foreground, "ansi:12".to_owned()));
        editor.edit(Edit::Color(2, Ground::Background, "role:info".to_owned()));

        drop(editor.view());
    }

    mod builtin_view {
        use transitus_core::profiles::builtin;

        use super::super::super::shell::{Env, Shell, ShellMessage};
        use super::*;

        type Msg = ShellMessage<transitus_core::model::HighlightProfileId, Edit>;

        struct Fixture {
            dir: tempfile::TempDir,
            env: Env<HighlightProfile>,
            shell: Shell<HighlightEditor>,
            common: &'static BuiltinHighlight,
        }

        /// A shell over an empty data dir with Common open.
        fn fixture() -> Fixture {
            let dir = tempfile::tempdir().expect("tempdir");
            let env = Env::<HighlightProfile>::open(dir.path()).expect("env");
            let shell = Shell::<HighlightEditor>::open(&env);
            let common = builtin::get(builtin::id_of("common").expect("common")).expect("built-in");
            let mut fixture = Fixture {
                dir,
                env,
                shell,
                common,
            };
            fixture.send(ShellMessage::Select(common.profile.id));
            fixture
        }

        impl Fixture {
            fn send(&mut self, message: Msg) {
                self.shell.update(message, &mut self.env);
            }

            fn listed(&self) -> Vec<String> {
                self.env
                    .store
                    .list()
                    .expect("list")
                    .into_iter()
                    .map(|entry| entry.name)
                    .collect()
            }
        }

        #[test]
        fn selecting_a_builtin_opens_it_read_only_and_typing_changes_nothing() {
            let mut f = fixture();
            assert!(f.shell.is_read_only());
            assert!(!f.shell.is_new());
            let before = f.listed();

            f.send(ShellMessage::Name("Renamed".to_owned()));
            f.send(ShellMessage::Save);
            f.send(ShellMessage::Delete);
            f.send(ShellMessage::ConfirmDelete);

            assert_eq!(f.shell.name(), Some(f.common.profile.name.as_str()));
            assert!(!f.shell.is_dirty());
            assert!(!f.shell.is_confirming());
            assert_eq!(f.shell.notice(), None);
            assert_eq!(f.listed(), before);
            let commons = before
                .iter()
                .filter(|name| **name == f.common.profile.name)
                .count();
            assert_eq!(commons, 1);
            assert!(f.shell.default_message().is_none(), "Enter does not save");
            drop(f.shell.view());
        }

        #[test]
        fn a_builtin_is_not_made_the_default_here() {
            let mut f = fixture();

            f.send(ShellMessage::ToggleDefault);

            assert_eq!(f.shell.default_id(), None);
            let reopened = Env::<HighlightProfile>::open(f.dir.path()).expect("env");
            assert_eq!(
                reopened.default_id(),
                None,
                "the protocol profiles name the default highlight profile"
            );
        }

        #[test]
        fn duplicating_a_builtin_opens_an_editable_copy_that_saves_as_a_user_profile() {
            let mut f = fixture();
            let builtin_id = f.common.profile.id;
            let rules = f.common.profile.rules.len();

            f.send(ShellMessage::Duplicate);

            assert!(f.shell.is_new());
            assert!(!f.shell.is_read_only());
            assert!(f.shell.is_dirty());
            let editor = f.shell.editor().expect("open");
            assert!(!editor.is_read_only());
            assert_eq!(editor.rule_count(), rules);
            assert_eq!(editor.sample_text(), strings::HIGHLIGHT_SAMPLE);
            let copy_name = f.shell.name().expect("name").to_owned();
            assert_eq!(copy_name, format!("{} copy", f.common.profile.name));

            f.send(ShellMessage::Edit(Edit::AddRule));
            f.send(ShellMessage::Edit(Edit::Pattern(rules, "extra".to_owned())));
            f.send(ShellMessage::Save);

            assert!(f.shell.problems().is_empty(), "{:?}", f.shell.problems());
            assert!(!f.shell.is_new());
            let list = f.env.store.list().expect("list");
            let saved = list.iter().find(|e| e.name == copy_name).expect("copy");
            assert!(!saved.builtin);
            assert_ne!(saved.id, builtin_id);
            let stored = f.env.store.load(saved.id).expect("load");
            assert_eq!(stored.rules.len(), rules + 1);
            let kept = list.iter().find(|e| e.id == builtin_id).expect("built-in");
            assert!(kept.builtin);
            assert_eq!(
                f.env.store.load(builtin_id).expect("load"),
                f.common.profile
            );
        }

        #[test]
        fn a_new_user_profile_may_take_a_builtins_name() {
            let mut f = fixture();
            f.send(ShellMessage::New);
            f.send(ShellMessage::Name(f.common.profile.name.clone()));

            f.send(ShellMessage::Save);

            assert!(f.shell.problems().is_empty(), "{:?}", f.shell.problems());
            let commons = f
                .listed()
                .into_iter()
                .filter(|name| *name == f.common.profile.name)
                .count();
            assert_eq!(commons, 2);
        }

        #[test]
        fn a_builtin_editor_ignores_every_edit_but_the_test_box() {
            let mut f = fixture();
            let rules = f.common.profile.rules.len();
            let first = f.common.profile.rules[0].clone();

            for edit in [
                Edit::Pattern(0, "..".to_owned()),
                Edit::AddRule,
                Edit::RemoveRule(0),
                Edit::MoveDown(0),
                Edit::MoveUp(1),
                Edit::Style(0, StyleFlag::Italic, true),
                Edit::Color(0, Ground::Foreground, "#010203".to_owned()),
                Edit::Enabled(0, false),
            ] {
                f.send(ShellMessage::Edit(edit));
            }

            let editor = f.shell.editor().expect("open");
            assert_eq!(editor.rule_count(), rules);
            assert_eq!(editor.rule(0), &first);
            assert!(!editor.is_dirty());
            assert!(!f.shell.is_dirty());
        }

        #[test]
        fn a_builtin_test_box_starts_from_its_own_sample_and_stays_usable() {
            let mut f = fixture();
            let editor = f.shell.editor().expect("open");
            assert_eq!(editor.sample_text(), f.common.sample);
            assert_ne!(f.common.sample, strings::HIGHLIGHT_SAMPLE);
            let lines_before = editor.analysis().lines.len();

            f.send(ShellMessage::Edit(Edit::Sample(text_editor::Action::Edit(
                text_editor::Edit::Paste(std::sync::Arc::new("\nextra line".to_owned())),
            ))));

            let editor = f.shell.editor().expect("open");
            assert_eq!(editor.analysis().lines.len(), lines_before + 1);
            assert!(!editor.is_dirty());
        }

        #[test]
        fn every_rule_of_every_builtin_has_a_note_and_the_view_builds() {
            for built in builtin::all() {
                let editor = HighlightEditor::open(&built.profile);
                assert!(editor.is_read_only(), "{}", built.slug);
                for index in 0..editor.rule_count() {
                    assert!(editor.note(index).is_some(), "{} rule {index}", built.slug);
                }
                drop(editor.view());
            }
        }

        #[test]
        fn a_user_profile_keeps_the_default_sample_and_the_editable_view() {
            let editor = editor_with(vec![rule("a")]);

            assert!(!editor.is_read_only());
            assert_eq!(editor.sample_text(), strings::HIGHLIGHT_SAMPLE);
            assert!(editor.note(0).is_none());
        }
    }
}
