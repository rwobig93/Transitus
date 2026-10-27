//! Stored highlight rules as the terminal's highlight engine takes them.
//!
//! A saved rule ([`transitus_core::model::HighlightRule`]) has a pattern, an enabled flag, two
//! optional colors and a style. The engine (`transitus_term::highlight`) takes a different
//! profile type, so [`CompiledRules`] converts: only enabled rules are compiled, every rule gets
//! priority 0 (the engine breaks ties in favour of the earlier rule, so **list order is the
//! precedence**), and a rule is named after its position. The saved model has no priority field
//! and no rule name. The profile editor's test box and a terminal session both compile through
//! here, so a rule means the same in both. A rule that does not compile is left out and the
//! others still work. [`HighlightValidator`] is the save-time check of a whole profile.

use transitus_core::model::{
    HighlightColor, HighlightProfile as StoredProfile, HighlightRule, Rgb, TextStyle,
};
use transitus_core::profiles::ProfileValidator;

use crate::cell::Color as CellColor;
use crate::highlight::{self, CompiledProfile, Overlay, ProfileError};

/// Why the rules as a whole do not compile.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProfileFailure {
    TooManyRules {
        count: usize,
    },
    /// The engine's own words.
    Engine(String),
}

/// Stored rules compiled for the engine, with the ones that failed.
pub struct CompiledRules {
    /// The rules that compile; `None` when none do or the set as a whole is refused.
    pub compiled: Option<CompiledProfile>,
    /// The position in the stored list of each compiled rule, in the engine's order.
    pub positions: Vec<usize>,
    /// The engine's error for each rule that does not compile, by position in the stored list.
    pub rule_errors: Vec<(usize, String)>,
    pub failure: Option<ProfileFailure>,
}

impl CompiledRules {
    pub fn new(name: &str, rules: &[HighlightRule]) -> Self {
        let (profile, positions) = engine_profile(name, rules);
        let mut result = Self {
            compiled: None,
            positions,
            rule_errors: Vec::new(),
            failure: None,
        };
        match profile.compile() {
            Ok(compiled) => result.compiled = Some(compiled),
            Err(ProfileError::InvalidRules(errors)) => {
                for error in errors {
                    if let Some(position) = result.positions.get(error.index) {
                        result.rule_errors.push((*position, error.message));
                    }
                }
                result.retain_valid(name, rules);
            }
            Err(ProfileError::TooManyRules { count, .. }) => {
                result.failure = Some(ProfileFailure::TooManyRules { count });
            }
            Err(ProfileError::CombinedBuild(message)) => {
                result.failure = Some(ProfileFailure::Engine(message));
            }
        }
        result
    }

    /// Compiles the enabled rules that have no error.
    fn retain_valid(&mut self, name: &str, rules: &[HighlightRule]) {
        let valid: Vec<usize> = self
            .positions
            .iter()
            .copied()
            .filter(|position| self.rule_errors.iter().all(|(bad, _)| bad != position))
            .collect();
        let valid_rules: Vec<HighlightRule> = valid.iter().map(|i| rules[*i].clone()).collect();
        // All of these are enabled, so the engine's rule numbers follow `valid`.
        let (subset, _) = engine_profile(name, &valid_rules);
        self.positions = valid;
        self.compiled = subset.compile().ok();
    }

    /// The positions (in the stored list) of the rules left out, for a log line.
    pub fn skipped(&self) -> Vec<usize> {
        self.rule_errors
            .iter()
            .map(|(position, _)| *position)
            .collect()
    }
}

/// The save-time check of a stored highlight profile: every rule, enabled or not, must compile
/// and the set must be within the engine's limits. The editor and the automation API share it,
/// so a profile one accepts the other does too.
pub struct HighlightValidator;

impl ProfileValidator<StoredProfile> for HighlightValidator {
    fn validate(&self, profile: &StoredProfile) -> Result<(), Vec<String>> {
        let result = CompiledRules::new(&profile.name, &profile.rules);
        let mut problems: Vec<String> = result
            .rule_errors
            .iter()
            .map(|(position, message)| format!("rule {}: {message}", position + 1))
            .collect();
        for (position, rule) in profile.rules.iter().enumerate() {
            for color in [rule.fg, rule.bg].into_iter().flatten() {
                if let HighlightColor::Palette(index) = color
                    && !color.is_valid()
                {
                    problems.push(format!(
                        "rule {}: palette colour {index} is not one of 0-{}",
                        position + 1,
                        HighlightColor::PALETTE_SIZE - 1
                    ));
                }
            }
        }
        match result.failure {
            Some(ProfileFailure::TooManyRules { count }) => problems.push(format!(
                "{count} rules are more than the {} allowed",
                highlight::MAX_RULES
            )),
            Some(ProfileFailure::Engine(message)) => problems.push(message),
            None => {}
        }
        if problems.is_empty() {
            Ok(())
        } else {
            Err(problems)
        }
    }
}

/// A palette or role colour is drawn from the tab's terminal palette, so it follows the colour
/// profile and the high-contrast themes.
fn cell_color(color: HighlightColor) -> CellColor {
    match color {
        HighlightColor::Rgb(Rgb { r, g, b }) => CellColor::Rgb(r, g, b),
        HighlightColor::Palette(index) => CellColor::Indexed(index),
        HighlightColor::Role(role) => CellColor::Indexed(role.palette_index()),
    }
}

/// The engine's overlay for a stored rule.
fn overlay(rule: &HighlightRule) -> Overlay {
    Overlay {
        fg: rule.fg.map(cell_color),
        bg: rule.bg.map(cell_color),
        bold: rule.style.contains(TextStyle::BOLD),
        italic: rule.style.contains(TextStyle::ITALIC),
        underline: rule.style.contains(TextStyle::UNDERLINE),
        blink: rule.style.contains(TextStyle::BLINK),
    }
}

/// The engine's profile for `rules`: the enabled ones, in order, paired with their position in
/// `rules`.
fn engine_profile(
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
            // A group too large for `usize` is past the engine's group limit anyway.
            group: rule
                .group
                .map(|group| usize::try_from(group).unwrap_or(usize::MAX)),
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

#[cfg(test)]
mod tests {
    use transitus_core::model::HighlightProfileId;

    use super::*;
    use crate::highlight::MAX_RULES;

    fn profile(rules: Vec<HighlightRule>) -> StoredProfile {
        StoredProfile {
            id: HighlightProfileId::random(),
            name: "p".to_owned(),
            rules,
            schema_version: StoredProfile::SCHEMA_VERSION,
        }
    }

    #[test]
    fn the_validator_names_each_rule_that_does_not_compile() {
        let rules = vec![
            rule("a", true),
            rule("(bad", true),
            rule("(also bad", false),
        ];

        let problems = HighlightValidator
            .validate(&profile(rules))
            .expect_err("invalid");

        assert_eq!(
            problems.len(),
            1,
            "a disabled rule is not compiled: {problems:?}"
        );
        assert!(problems[0].starts_with("rule 2: "), "{problems:?}");
    }

    #[test]
    fn the_validator_refuses_more_rules_than_the_engine_allows() {
        let accepted = profile(vec![rule("x", true); MAX_RULES]);
        let refused = profile(vec![rule("x", true); MAX_RULES + 1]);

        assert_eq!(HighlightValidator.validate(&accepted), Ok(()));
        let problems = HighlightValidator.validate(&refused).expect_err("too many");
        assert_eq!(problems.len(), 1);
        assert!(problems[0].contains(&MAX_RULES.to_string()), "{problems:?}");
    }

    fn rule(regex: &str, enabled: bool) -> HighlightRule {
        HighlightRule {
            regex: regex.to_owned(),
            enabled,
            fg: Some(Rgb { r: 1, g: 2, b: 3 }.into()),
            bg: None,
            style: TextStyle::empty(),
            group: None,
        }
    }

    #[test]
    fn palette_and_role_colours_draw_from_the_terminal_palette() {
        use transitus_core::model::HighlightRole;

        let mut palette = rule("x", true);
        palette.fg = Some(HighlightColor::Palette(12));
        palette.bg = Some(HighlightColor::Role(HighlightRole::Danger));
        let mut roles = rule("y", true);
        roles.fg = Some(HighlightColor::Role(HighlightRole::Info));
        roles.bg = Some(HighlightColor::Role(HighlightRole::Success));

        let compiled = CompiledRules::new("t", &[palette, roles])
            .compiled
            .expect("compiles");
        let colors = |index| {
            let overlay = compiled.overlay(index).expect("rule");
            (overlay.fg, overlay.bg)
        };

        assert_eq!(
            colors(0),
            (Some(CellColor::Indexed(12)), Some(CellColor::Indexed(1)))
        );
        assert_eq!(
            colors(1),
            (Some(CellColor::Indexed(6)), Some(CellColor::Indexed(2)))
        );
    }

    #[test]
    fn a_stored_group_colours_only_that_group_and_a_bad_one_is_named_by_rule() {
        let mut value = rule(r"(\w+)=(\d+)", true);
        value.group = Some(2);
        let mut missing = rule(r"(a)", true);
        missing.group = Some(2);
        let mut huge = rule(r"(a)", true);
        huge.group = Some(u32::MAX);

        let compiled = CompiledRules::new("t", std::slice::from_ref(&value))
            .compiled
            .expect("compiles");
        let spans: Vec<_> = compiled
            .spans_in("mtu=1500")
            .iter()
            .map(|s| (s.start, s.end))
            .collect();
        assert_eq!(spans, [(4, 8)]);

        let problems = HighlightValidator
            .validate(&profile(vec![value, missing, huge]))
            .expect_err("bad groups");
        assert_eq!(problems.len(), 2, "{problems:?}");
        assert_eq!(
            problems[0],
            "rule 2: group 2 does not exist, the pattern has 1 group"
        );
        assert!(problems[1].starts_with("rule 3: group "), "{problems:?}");
    }

    #[test]
    fn the_validator_refuses_a_palette_colour_past_the_sixteen_ansi_ones() {
        let mut fine = rule("a", true);
        fine.fg = Some(HighlightColor::Palette(15));
        let mut past = rule("b", false);
        past.bg = Some(HighlightColor::Palette(16));

        assert_eq!(
            HighlightValidator.validate(&profile(vec![fine.clone()])),
            Ok(())
        );
        let problems = HighlightValidator
            .validate(&profile(vec![fine, past]))
            .expect_err("out of range");

        assert_eq!(
            problems,
            ["rule 2: palette colour 16 is not one of 0-15"],
            "a disabled rule is checked too"
        );
    }

    #[test]
    fn skipped_rules_keep_the_positions_of_the_ones_that_compile() {
        let rules = [
            rule("a", true),
            rule("(bad", true),
            rule("off", false),
            rule("c", true),
        ];

        let result = CompiledRules::new("t", &rules);

        assert_eq!(result.positions, [0, 3]);
        assert_eq!(result.skipped(), [1]);
        assert_eq!(result.compiled.expect("two rules").rule_count(), 2);
    }

    #[test]
    fn earlier_rules_take_precedence() {
        let rules = [rule("ERR", true), rule("ERROR", true)];

        let compiled = CompiledRules::new("t", &rules).compiled.expect("compiles");
        let spans: Vec<_> = compiled
            .spans_in("ERROR")
            .iter()
            .map(|s| (s.start..s.end, s.rule))
            .collect();

        assert_eq!(spans, [(0..3, 0), (3..5, 1)]);
    }

    #[test]
    fn more_rules_than_the_engine_allows_compile_to_nothing() {
        let rules = vec![rule("x", true); MAX_RULES + 1];

        let result = CompiledRules::new("t", &rules);

        assert!(result.compiled.is_none());
        assert_eq!(
            result.failure,
            Some(ProfileFailure::TooManyRules {
                count: MAX_RULES + 1
            })
        );
    }

    #[test]
    fn the_overlay_carries_colors_and_styles() {
        let mut styled = rule("x", true);
        styled.style = TextStyle::BOLD | TextStyle::UNDERLINE;

        let compiled = CompiledRules::new("t", &[styled])
            .compiled
            .expect("compiles");
        let overlay = compiled.overlay(0).expect("rule 0");

        assert_eq!(overlay.fg, Some(CellColor::Rgb(1, 2, 3)));
        assert_eq!(overlay.bg, None);
        assert!(overlay.bold && overlay.underline && !overlay.italic && !overlay.blink);
    }

    #[test]
    fn the_blink_style_reaches_the_overlay_and_its_attributes() {
        let mut blinking = rule("x", true);
        blinking.style = TextStyle::BLINK;

        let compiled = CompiledRules::new("t", &[blinking])
            .compiled
            .expect("compiles");
        let overlay = compiled.overlay(0).expect("rule 0");

        assert!(overlay.blink && !overlay.bold);
        let applied = overlay.apply_to(crate::cell::Attrs::default());
        assert!(applied.flags.contains(crate::cell::AttrFlags::BLINK));
    }
}
