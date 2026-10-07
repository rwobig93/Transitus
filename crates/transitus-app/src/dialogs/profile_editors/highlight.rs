//! The highlight profile editor: an ordered list of rules (pattern, colors, style), a test box
//! that shows what the rules match in pasted sample text, and warnings about the size limits.
//!
//! # Stored rules and the engine
//!
//! A saved rule ([`transitus_core::model::HighlightRule`]) has a pattern, an enabled flag, two
//! optional colors and a style. The engine (`transitus_term::highlight`) takes a different
//! profile type, so [`engine_profile`] converts: only enabled rules are compiled, every rule gets
//! priority 0 (the engine breaks ties in favour of the earlier rule, so **list order is the
//! precedence**), and a rule is named after its position. The saved model has no priority field
//! and no rule name; the editor does not invent them.
//!
//! # What the test box shows
//!
//! Every edit recompiles the enabled rules with the engine's own `compile`, so the errors are the
//! engine's: each bad rule is reported next to that rule, all at once. A profile with bad rules
//! cannot be saved, but the test box keeps working with the rules that are valid. Matches come
//! from `CompiledProfile::spans_in` line by line, like the terminal applies them (a match never
//! spans a line break). The sample is bounded ([`MAX_SAMPLE_LINES`], [`MAX_SAMPLE_LINE_BYTES`])
//! so a huge paste cannot stall the dialog.

use iced::font::Weight;
use iced::widget::text::Span;
use iced::widget::{
    Column, button, column, container, rich_text, row, scrollable, span, text, text_editor,
    text_input,
};
use iced::{Background, Color, Element, Font, Length};
use transitus_core::model::{HighlightProfile, HighlightRule, Rgb, TextStyle};
use transitus_term::cell::Color as CellColor;
use transitus_term::highlight::{
    self, CompiledProfile, MAX_PATTERN_BYTES, MAX_RULES, Overlay, ProfileError,
};

use super::color_import;
use super::shell::ProfileEditor;
use crate::strings;
use crate::theme::MONO_FONT;
use crate::widgets::key_button::key_button;
use crate::widgets::key_check::key_check;

/// Lines of the sample that are matched; the rest are ignored.
pub const MAX_SAMPLE_LINES: usize = 200;
/// Bytes of one sample line that are matched (cut on a character boundary).
pub const MAX_SAMPLE_LINE_BYTES: usize = 2048;
/// A count or length is warned about from this many percent of its limit.
const WARN_PERCENT: usize = 80;
const SAMPLE_HEIGHT: f32 = 110.0;

/// The styles the editor offers: the ones the engine draws. Strikethrough and blink (also in the
/// saved model) are kept as they are.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StyleFlag {
    Bold,
    Italic,
    Underline,
}

impl StyleFlag {
    pub const ALL: [StyleFlag; 3] = [StyleFlag::Bold, StyleFlag::Italic, StyleFlag::Underline];

    const fn flag(self) -> TextStyle {
        match self {
            StyleFlag::Bold => TextStyle::BOLD,
            StyleFlag::Italic => TextStyle::ITALIC,
            StyleFlag::Underline => TextStyle::UNDERLINE,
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
    Style(usize, StyleFlag, bool),
    Sample(text_editor::Action),
}

/// A rule as being edited: the stored rule, and the text of its two color fields (which differs
/// from the colors while a field holds something that is not a color).
#[derive(Clone, Debug, PartialEq)]
struct RuleDraft {
    rule: HighlightRule,
    fg_text: String,
    bg_text: String,
}

impl RuleDraft {
    fn new(rule: HighlightRule) -> Self {
        Self {
            fg_text: rule.fg.map(color_import::format_hex).unwrap_or_default(),
            bg_text: rule.bg.map(color_import::format_hex).unwrap_or_default(),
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
        })
    }

    fn text_invalid(text: &str) -> bool {
        !text.trim().is_empty() && color_import::parse_hex(text).is_none()
    }

    fn has_invalid_color(&self) -> bool {
        Self::text_invalid(&self.fg_text) || Self::text_invalid(&self.bg_text)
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

/// Why the rules as a whole do not compile.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProfileFailure {
    TooManyRules {
        count: usize,
    },
    /// The engine's own words.
    Engine(String),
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

fn cell_color(color: Rgb) -> CellColor {
    CellColor::Rgb(color.r, color.g, color.b)
}

/// The engine's overlay for a stored rule.
fn overlay(rule: &HighlightRule) -> Overlay {
    Overlay {
        fg: rule.fg.map(cell_color),
        bg: rule.bg.map(cell_color),
        bold: rule.style.contains(TextStyle::BOLD),
        italic: rule.style.contains(TextStyle::ITALIC),
        underline: rule.style.contains(TextStyle::UNDERLINE),
    }
}

/// The engine's profile for `rules`: the enabled ones, in order, paired with their position in
/// `rules`. This is the bridge from what is stored to what the terminal's highlight engine
/// compiles.
pub fn engine_profile(
    name: &str,
    rules: &[HighlightRule],
) -> (highlight::HighlightProfile, Vec<usize>) {
    let mut positions = Vec::new();
    let mut engine_rules = Vec::new();
    for (index, rule) in rules.iter().enumerate().filter(|(_, r)| r.enabled) {
        positions.push(index);
        engine_rules.push(highlight::HighlightRule {
            name: format!("rule {}", index + 1),
            pattern: rule.regex.clone(),
            priority: 0,
            overlay: overlay(rule),
        });
    }
    (
        highlight::HighlightProfile {
            name: name.to_owned(),
            rules: engine_rules,
        },
        positions,
    )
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
    let (profile, mut positions) = engine_profile("", rules);
    let compiled: Option<CompiledProfile> = match profile.compile() {
        Ok(compiled) => Some(compiled),
        Err(ProfileError::InvalidRules(errors)) => {
            for error in errors {
                if let Some(position) = positions.get(error.index) {
                    analysis.rule_errors.push((*position, error.message));
                }
            }
            // Keep testing with the rules that are valid.
            let bad: Vec<usize> = analysis.rule_errors.iter().map(|(i, _)| *i).collect();
            let valid: Vec<usize> = (0..rules.len())
                .filter(|i| rules[*i].enabled && !bad.contains(i))
                .collect();
            let valid_rules: Vec<HighlightRule> = valid.iter().map(|i| rules[*i].clone()).collect();
            // All of these are enabled, so the engine's rule numbers follow `valid`.
            let (subset, _) = engine_profile("", &valid_rules);
            positions = valid;
            subset.compile().ok()
        }
        Err(ProfileError::TooManyRules { count, .. }) => {
            analysis.profile_error = Some(ProfileFailure::TooManyRules { count });
            None
        }
        Err(ProfileError::CombinedBuild(message)) => {
            analysis.profile_error = Some(ProfileFailure::Engine(message));
            None
        }
    };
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
}

impl HighlightEditor {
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
        let color = if typed.trim().is_empty() {
            Some(None)
        } else {
            color_import::parse_hex(&typed).map(Some)
        };
        let (text, slot) = match ground {
            Ground::Foreground => (&mut draft.fg_text, &mut draft.rule.fg),
            Ground::Background => (&mut draft.bg_text, &mut draft.rule.bg),
        };
        if let Some(color) = color {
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
        let mut editor = Self {
            saved: profile.rules.clone(),
            rules: profile.rules.iter().cloned().map(RuleDraft::new).collect(),
            sample: text_editor::Content::with_text(strings::HIGHLIGHT_SAMPLE),
            analysis: Analysis::default(),
        };
        editor.reanalyze();
        editor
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

    fn is_dirty(&self) -> bool {
        let unchanged = self.rules.len() == self.saved.len()
            && self.rules.iter().zip(&self.saved).all(|(draft, saved)| {
                &draft.rule == saved
                    && draft.fg_text == saved.fg.map(color_import::format_hex).unwrap_or_default()
                    && draft.bg_text == saved.bg.map(color_import::format_hex).unwrap_or_default()
            });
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
                .size(12)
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
            rules = rules.push(self.rule_view(index, draft));
        }
        content = content
            .push(rules)
            .push(
                key_button(text(strings::HIGHLIGHT_ADD_RULE))
                    .on_press_maybe((count < MAX_RULES).then_some(Edit::AddRule)),
            )
            .push(self.test_view());
        content.into()
    }
}

impl HighlightEditor {
    fn rule_view<'a>(&'a self, index: usize, draft: &'a RuleDraft) -> Element<'a, Edit> {
        let count = self.rules.len();
        let first = row![
            key_check(draft.rule.enabled)
                .label(strings::HIGHLIGHT_ENABLED)
                .on_toggle(move |on| Edit::Enabled(index, on)),
            text_input(strings::HIGHLIGHT_PLACEHOLDER_PATTERN, &draft.rule.regex)
                .on_input(move |pattern| Edit::Pattern(index, pattern))
                .font(MONO_FONT),
            key_button(text(strings::HIGHLIGHT_MOVE_UP))
                .on_press_maybe((index > 0).then_some(Edit::MoveUp(index)))
                .style(button::secondary),
            key_button(text(strings::HIGHLIGHT_MOVE_DOWN))
                .on_press_maybe((index + 1 < count).then_some(Edit::MoveDown(index)))
                .style(button::secondary),
            key_button(text(strings::HIGHLIGHT_REMOVE))
                .on_press(Edit::RemoveRule(index))
                .style(button::danger),
        ]
        .spacing(8)
        .align_y(iced::Alignment::Center);

        let color_field = |ground: Ground, label: &'static str, value: &'a str| {
            row![
                text(label),
                text_input(strings::HIGHLIGHT_PLACEHOLDER_COLOR, value)
                    .on_input(move |typed| Edit::Color(index, ground, typed))
                    .width(96),
            ]
            .spacing(6)
            .align_y(iced::Alignment::Center)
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
            .size(12)
            .style(crate::theme::secondary_text),
        );

        let mut cell = column![first, second].spacing(4);
        if draft.has_invalid_color() {
            cell = cell.push(
                text(strings::HIGHLIGHT_COLOR_INVALID)
                    .size(12)
                    .style(text::danger),
            );
        }
        if let Some(error) = self.analysis.error_of(index) {
            cell = cell.push(
                text(strings::highlight_rule_error(index, error))
                    .size(12)
                    .style(text::danger),
            );
        }
        container(cell)
            .padding(8)
            .width(Length::Fill)
            .style(container::bordered_box)
            .into()
    }

    fn test_view(&self) -> Element<'_, Edit> {
        let input = text_editor(&self.sample)
            .placeholder(strings::HIGHLIGHT_SAMPLE_PLACEHOLDER)
            .on_action(Edit::Sample)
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
            .size(12)
            .style(crate::theme::secondary_text),
            container(scrollable(lines).width(Length::Fill))
                .padding(8)
                .max_height(SAMPLE_HEIGHT)
                .width(Length::Fill)
                .style(container::bordered_box),
        ]
        .spacing(6)
        .into()
    }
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
        let mut marked = span(piece(hit.start, hit.end));
        if let Some(draft) = rules.get(hit.rule) {
            let rule = &draft.rule;
            if let Some(fg) = rule.fg {
                marked = marked.color(Color::from_rgb8(fg.r, fg.g, fg.b));
            }
            if let Some(bg) = rule.bg {
                marked = marked.background(Background::Color(Color::from_rgb8(bg.r, bg.g, bg.b)));
            }
            if rule.style.contains(TextStyle::BOLD) {
                marked = marked.font(Font {
                    weight: Weight::Bold,
                    ..MONO_FONT
                });
            }
            marked = marked.underline(rule.style.contains(TextStyle::UNDERLINE));
        }
        spans.push(marked);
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
    use super::*;

    fn rule(regex: &str) -> HighlightRule {
        HighlightRule {
            regex: regex.to_owned(),
            enabled: true,
            fg: Some(Rgb { r: 255, g: 0, b: 0 }),
            bg: None,
            style: TextStyle::BOLD,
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
        assert_eq!(edited.fg, Some(Rgb { r: 0, g: 255, b: 0 }));
        assert_eq!(
            edited.bg,
            Some(Rgb {
                r: 16,
                g: 16,
                b: 16
            })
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

        drop(editor.view());
    }
}
