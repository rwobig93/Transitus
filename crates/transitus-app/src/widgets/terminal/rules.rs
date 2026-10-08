//! Stored highlight rules as the terminal's highlight engine takes them.
//!
//! A saved rule ([`transitus_core::model::HighlightRule`]) has a pattern, an enabled flag, two
//! optional colors and a style. The engine (`transitus_term::highlight`) takes a different
//! profile type, so [`CompiledRules`] converts: only enabled rules are compiled, every rule gets
//! priority 0 (the engine breaks ties in favour of the earlier rule, so **list order is the
//! precedence**), and a rule is named after its position. The saved model has no priority field
//! and no rule name. The profile editor's test box and a terminal session both compile through
//! here, so a rule means the same in both. A rule that does not compile is left out and the
//! others still work.

use transitus_core::model::{HighlightRule, Rgb, TextStyle};
use transitus_term::cell::Color as CellColor;
use transitus_term::highlight::{self, CompiledProfile, Overlay, ProfileError};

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
    use transitus_term::highlight::MAX_RULES;

    use super::*;

    fn rule(regex: &str, enabled: bool) -> HighlightRule {
        HighlightRule {
            regex: regex.to_owned(),
            enabled,
            fg: Some(Rgb { r: 1, g: 2, b: 3 }),
            bg: None,
            style: TextStyle::empty(),
        }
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
        assert!(overlay.bold && overlay.underline && !overlay.italic);
    }
}
