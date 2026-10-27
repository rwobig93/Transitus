//! Gate for every built-in highlight profile against the real engine: it compiles, uses no
//! Unicode word boundary, stays small, matches a golden corpus line by line and survives
//! non-ASCII rows. A new built-in needs only its TOML source and a corpus file.

use std::fmt::Write as _;
use std::ops::Range;
use std::path::PathBuf;
use std::sync::Arc;

use regex_automata::nfa::thompson::NFA;
use regex_automata::util::look::Look;
use transitus_core::model::{HighlightProfile, HighlightProfileId, HighlightRule, TextStyle};
use transitus_core::profiles::ProfileValidator;
use transitus_core::profiles::builtin::{self, BuiltinHighlight, Role};
use transitus_term::grid::Grid;
use transitus_term::highlight::{FrameBudget, HighlightEngine, ProfileSelection};
use transitus_term::scrollback::{Scrollback, ScrollbackConfig};
use transitus_term::stored_rules::{CompiledRules, HighlightValidator};

const MAX_BUILTIN_RULES: usize = 64;
const MAX_BUILTIN_PATTERN_BYTES: usize = 1024;

/// A coloured byte range of a corpus line.
type RoleSpan = (Range<usize>, Role);

/// Sorts spans and joins neighbours of the same role, so a split match equals a whole one.
fn normalise(mut spans: Vec<RoleSpan>) -> Vec<RoleSpan> {
    spans.sort_by_key(|(range, _)| range.start);
    let mut merged: Vec<RoleSpan> = Vec::new();
    for (range, role) in spans {
        match merged.last_mut() {
            Some((last, last_role)) if *last_role == role && last.end == range.start => {
                last.end = range.end;
            }
            _ => merged.push((range, role)),
        }
    }
    merged
}

/// One corpus line: the text with its markers removed and the spans they marked.
#[derive(Debug, PartialEq, Eq)]
struct CorpusLine {
    number: usize,
    text: String,
    expected: Vec<RoleSpan>,
}

/// A golden corpus: one test line per line, `{{role:text}}` marks text that must carry that
/// role, blank lines and lines starting with `# ` are ignored.
struct Corpus;

impl Corpus {
    fn parse(source: &str) -> Result<Vec<CorpusLine>, String> {
        let mut lines = Vec::new();
        for (index, raw) in source.lines().enumerate() {
            let number = index + 1;
            if raw.trim().is_empty() || raw.starts_with("# ") {
                continue;
            }
            if !raw.is_ascii() {
                return Err(format!("line {number}: the corpus is ASCII only"));
            }
            let (text, expected) =
                Self::parse_line(raw).map_err(|why| format!("line {number}: {why}"))?;
            lines.push(CorpusLine {
                number,
                text,
                expected: normalise(expected),
            });
        }
        Ok(lines)
    }

    fn parse_line(raw: &str) -> Result<(String, Vec<RoleSpan>), String> {
        let mut text = String::new();
        let mut spans = Vec::new();
        let mut rest = raw;
        while let Some(open) = rest.find("{{") {
            text.push_str(&rest[..open]);
            let marked = &rest[open + 2..];
            let close = marked
                .find("}}")
                .ok_or_else(|| "unterminated {{ marker".to_owned())?;
            let (name, body) = marked[..close]
                .split_once(':')
                .ok_or_else(|| format!("marker {:?} has no role", &marked[..close]))?;
            let role = Role::parse(name).ok_or_else(|| format!("unknown role {name:?}"))?;
            if body.is_empty() {
                return Err(format!("marker for role {name:?} marks no text"));
            }
            spans.push((text.len()..text.len() + body.len(), role));
            text.push_str(body);
            rest = &marked[close + 2..];
        }
        text.push_str(rest);
        Ok((text, spans))
    }
}

/// The ASCII-boundary lint: a Unicode word boundary sends the lazy DFA to a slow engine on
/// non-ASCII rows, so patterns must use `(?-u)\b`.
struct AsciiBoundaryLint;

impl AsciiBoundaryLint {
    fn violation(pattern: &str) -> Option<String> {
        let nfa = match NFA::new(pattern) {
            Ok(nfa) => nfa,
            Err(err) => return Some(format!("does not build an NFA: {err}")),
        };
        let looks = nfa.look_set_any();
        [Look::WordUnicode, Look::WordUnicodeNegate]
            .into_iter()
            .any(|look| looks.contains(look))
            .then(|| "uses a Unicode word boundary, write (?-u)\\b".to_owned())
    }
}

fn plain_rule(regex: &str) -> HighlightRule {
    HighlightRule {
        regex: regex.to_owned(),
        enabled: true,
        fg: None,
        bg: None,
        style: TextStyle::empty(),
        group: None,
    }
}

fn stored_profile(name: &str, rules: Vec<HighlightRule>) -> HighlightProfile {
    HighlightProfile {
        id: HighlightProfileId::random(),
        name: name.to_owned(),
        rules,
        schema_version: HighlightProfile::SCHEMA_VERSION,
    }
}

/// A grid and scrollback that rows are printed into, like a session would.
struct Term {
    grid: Grid,
    sb: Scrollback,
}

impl Term {
    fn new(rows: usize, cols: usize) -> Self {
        Self {
            grid: Grid::new(rows, cols),
            sb: Scrollback::new(ScrollbackConfig {
                max_lines: 200,
                max_bytes: usize::MAX,
            }),
        }
    }

    fn feed_lines(&mut self, lines: &[&str]) {
        for line in lines {
            let mut rest = *line;
            while !rest.is_empty() {
                let n = self.grid.write(&mut self.sb, rest);
                rest = &rest[n..];
            }
            self.grid.carriage_return();
            self.grid.linefeed(&mut self.sb);
        }
    }
}

/// Rows with non-ASCII text, wide characters and one long ASCII row.
fn mixed_rows() -> Vec<String> {
    let long: String = "ERROR ok 10.0.0.1 "
        .chars()
        .cycle()
        .take(300)
        .collect::<String>();
    vec![
        "日本語のログ ERROR 失敗 10.0.0.1".to_owned(),
        "│ eth0 is up │ HTTP/1.1 200 OK ✓".to_owned(),
        "naïve café failed to start".to_owned(),
        "emoji 🔥 timeout at 12:00:01".to_owned(),
        "┌──────┬──────┐ ├──────┼──────┤ └──────┴──────┘".to_owned(),
        long,
    ]
}

/// One built-in profile compiled for the engine, with the five checks. Each check returns its
/// problems, so the gates themselves can be tested.
struct BuiltinCase<'a> {
    highlight: &'a BuiltinHighlight,
    rules: CompiledRules,
}

impl<'a> BuiltinCase<'a> {
    fn new(highlight: &'a BuiltinHighlight) -> Self {
        Self {
            highlight,
            rules: CompiledRules::new(&highlight.profile.name, &highlight.profile.rules),
        }
    }

    fn slug(&self) -> &str {
        self.highlight.slug
    }

    fn problem(&self, rule: usize, what: impl std::fmt::Display) -> String {
        format!("{} rule {rule}: {what}", self.slug())
    }

    fn check_compile(&self) -> Vec<String> {
        let mut problems = Vec::new();
        if let Err(errors) = HighlightValidator.validate(&self.highlight.profile) {
            problems.extend(errors.into_iter().map(|e| format!("{}: {e}", self.slug())));
        }
        for (position, message) in &self.rules.rule_errors {
            problems.push(self.problem(*position, format!("does not compile: {message}")));
        }
        if let Some(failure) = &self.rules.failure {
            problems.push(format!("{}: {failure:?}", self.slug()));
        }
        if self.rules.compiled.is_none() {
            problems.push(format!("{}: no compiled profile", self.slug()));
        }
        problems
    }

    fn check_lint(&self) -> Vec<String> {
        let mut problems = Vec::new();
        for (index, rule) in self.highlight.profile.rules.iter().enumerate() {
            if let Some(why) = AsciiBoundaryLint::violation(&rule.regex) {
                problems.push(self.problem(index, why));
            }
        }
        problems
    }

    fn check_caps(&self) -> Vec<String> {
        let mut problems = Vec::new();
        let rules = &self.highlight.profile.rules;
        if rules.len() > MAX_BUILTIN_RULES {
            problems.push(format!(
                "{}: {} rules are more than {MAX_BUILTIN_RULES}",
                self.slug(),
                rules.len()
            ));
        }
        for (index, rule) in rules.iter().enumerate() {
            if rule.regex.len() > MAX_BUILTIN_PATTERN_BYTES {
                problems.push(self.problem(
                    index,
                    format!(
                        "pattern is {} bytes, more than {MAX_BUILTIN_PATTERN_BYTES}",
                        rule.regex.len()
                    ),
                ));
            }
            if !rule.enabled {
                problems.push(self.problem(index, "is disabled"));
            }
            let role = self.highlight.roles.get(index);
            let twin = rules[..index].iter().enumerate().find(|(before, other)| {
                other.regex == rule.regex && self.highlight.roles.get(*before) == role
            });
            if let Some((before, _)) = twin {
                problems.push(self.problem(index, format!("repeats rule {before}")));
            }
        }
        if self.highlight.sample.trim().is_empty() {
            problems.push(format!("{}: sample is empty", self.slug()));
        }
        if self.highlight.summary.trim().is_empty() {
            problems.push(format!("{}: summary is empty", self.slug()));
        }
        problems
    }

    fn corpus_path(&self) -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests")
            .join("builtin_corpus")
            .join(format!("{}.txt", self.slug()))
    }

    fn check_corpus(&self) -> Vec<String> {
        let path = self.corpus_path();
        match std::fs::read_to_string(&path) {
            Ok(text) => self.check_corpus_text(&text),
            Err(err) => vec![format!(
                "{}: no corpus {}: {err}",
                self.slug(),
                path.display()
            )],
        }
    }

    /// The roles the engine gives `text`, normalised.
    fn roles_in(&self, text: &str) -> Vec<RoleSpan> {
        let Some(compiled) = &self.rules.compiled else {
            return Vec::new();
        };
        let spans = compiled
            .spans_in(text)
            .into_iter()
            .map(|span| {
                let stored = self.rules.positions[span.rule];
                (span.start..span.end, self.highlight.roles[stored])
            })
            .collect();
        normalise(spans)
    }

    fn check_corpus_text(&self, source: &str) -> Vec<String> {
        let lines = match Corpus::parse(source) {
            Ok(lines) => lines,
            Err(why) => return vec![format!("{}: corpus: {why}", self.slug())],
        };
        if lines.is_empty() {
            return vec![format!("{}: corpus has no lines", self.slug())];
        }
        let mut problems = Vec::new();
        for line in lines {
            let found = self.roles_in(&line.text);
            if found != line.expected {
                problems.push(format!(
                    "{} corpus line {}: {:?}\n  expected {}\n  found    {}",
                    self.slug(),
                    line.number,
                    line.text,
                    Self::describe(&line.text, &line.expected),
                    Self::describe(&line.text, &found),
                ));
            }
        }
        problems
    }

    fn describe(text: &str, spans: &[RoleSpan]) -> String {
        if spans.is_empty() {
            return "nothing".to_owned();
        }
        let mut out = String::new();
        for (range, role) in spans {
            let _ = write!(out, "{{{{{}:{}}}}} ", role.name(), &text[range.clone()]);
        }
        out.trim_end().to_owned()
    }

    fn check_non_ascii(&self) -> Vec<String> {
        let Some(compiled) = &self.rules.compiled else {
            return Vec::new();
        };
        let mut problems = Vec::new();
        let rows = mixed_rows();
        for row in &rows {
            for span in compiled.spans_in(row) {
                let valid = span.start < span.end
                    && span.end <= row.len()
                    && row.is_char_boundary(span.start)
                    && row.is_char_boundary(span.end);
                if !valid {
                    problems.push(format!(
                        "{} row {row:?}: span {}..{} is not on char boundaries",
                        self.slug(),
                        span.start,
                        span.end
                    ));
                }
            }
        }

        let cols = 80;
        let mut term = Term::new(8, cols);
        let refs: Vec<&str> = rows.iter().map(String::as_str).collect();
        term.feed_lines(&refs);
        let mut engine =
            HighlightEngine::new(ProfileSelection::new(Some(Arc::new(compiled.clone()))));
        let budget = FrameBudget::unlimited();
        engine.apply_committed(&term.sb, &budget);
        engine.mark_screen_dirty();
        engine.apply_to_dirty(&term.grid, &term.sb, &budget);
        let first = term.sb.first_abs();
        for abs in first..first + (term.sb.len() + term.grid.rows()) as u64 {
            let mut previous_end = 0;
            for span in engine.spans(abs) {
                let valid = span.cols.start < span.cols.end
                    && span.cols.end <= cols
                    && span.cols.start >= previous_end;
                if !valid {
                    problems.push(format!(
                        "{} engine row {abs}: columns {:?} are outside the {cols} column row",
                        self.slug(),
                        span.cols
                    ));
                }
                previous_end = span.cols.end;
            }
        }
        problems
    }

    fn all_problems(&self) -> Vec<String> {
        let mut problems = self.check_compile();
        problems.extend(self.check_lint());
        problems.extend(self.check_caps());
        problems.extend(self.check_corpus());
        problems.extend(self.check_non_ascii());
        problems
    }
}

fn synthetic(rules: Vec<(&str, Role)>) -> BuiltinHighlight {
    let stored = rules
        .iter()
        .map(|(regex, _)| plain_rule(regex))
        .collect::<Vec<_>>();
    BuiltinHighlight {
        slug: "synthetic",
        summary: "summary".to_owned(),
        sample: "sample".to_owned(),
        roles: rules.iter().map(|(_, role)| *role).collect(),
        notes: rules.iter().map(|_| String::new()).collect(),
        profile: stored_profile("synthetic", stored),
    }
}

fn assert_clean(problems: Vec<String>) {
    assert!(problems.is_empty(), "\n{}", problems.join("\n"));
}

#[test]
fn every_built_in_profile_passes_the_gates() {
    assert!(!builtin::all().is_empty(), "no built-in profiles");
    let problems: Vec<String> = builtin::all()
        .iter()
        .flat_map(|highlight| BuiltinCase::new(highlight).all_problems())
        .collect();
    assert_clean(problems);
}

#[test]
fn every_fragment_compiles_and_uses_ascii_boundaries() {
    let mut problems = Vec::new();
    for fragment in builtin::fragments() {
        let result = CompiledRules::new(&fragment.id, &[plain_rule(&fragment.regex)]);
        if result.compiled.is_none() || !result.rule_errors.is_empty() || result.failure.is_some() {
            problems.push(format!(
                "fragment {}: does not compile: {:?}",
                fragment.id, result.rule_errors
            ));
        }
        if let Some(why) = AsciiBoundaryLint::violation(&fragment.regex) {
            problems.push(format!("fragment {}: {why}", fragment.id));
        }
    }
    assert_clean(problems);
}

#[test]
fn the_lint_rejects_a_unicode_boundary_and_accepts_an_ascii_one() {
    assert!(AsciiBoundaryLint::violation(r"\bfoo\b").is_some());
    assert!(AsciiBoundaryLint::violation(r"foo\B").is_some());
    assert!(AsciiBoundaryLint::violation(r"(?-u)\bfoo\b").is_none());
    assert!(AsciiBoundaryLint::violation(r"(?i-u)\bfoo\b").is_none());
    assert!(AsciiBoundaryLint::violation(r"(?-u:\b)foo").is_none());
    assert!(AsciiBoundaryLint::violation("(unclosed").is_some());
}

#[test]
fn the_rule_cap_trips_on_sixty_five_rules() {
    let patterns: Vec<String> = (0..=MAX_BUILTIN_RULES)
        .map(|i| format!("word{i}x"))
        .collect();
    let case = synthetic(patterns.iter().map(|p| (p.as_str(), Role::Info)).collect());
    let problems = BuiltinCase::new(&case).check_caps();
    assert!(
        problems.iter().any(|p| p.contains("65 rules")),
        "{problems:?}"
    );
}

#[test]
fn the_size_cap_trips_on_a_long_pattern() {
    let long = "a".repeat(MAX_BUILTIN_PATTERN_BYTES + 1);
    let case = synthetic(vec![(long.as_str(), Role::Info)]);
    let problems = BuiltinCase::new(&case).check_caps();
    assert!(
        problems.iter().any(|p| p.contains("synthetic rule 0")),
        "{problems:?}"
    );
    let fine = synthetic(vec![("ok", Role::Info)]);
    assert_clean(BuiltinCase::new(&fine).check_caps());
}

#[test]
fn the_caps_refuse_a_repeated_rule_and_a_disabled_rule() {
    let mut case = synthetic(vec![("abc", Role::Info), ("abc", Role::Info)]);
    case.profile.rules[0].enabled = false;
    let problems = BuiltinCase::new(&case).check_caps();
    assert!(
        problems.iter().any(|p| p.contains("is disabled")),
        "{problems:?}"
    );
    assert!(
        problems.iter().any(|p| p.contains("repeats rule 0")),
        "{problems:?}"
    );
}

#[test]
fn a_corpus_line_of_the_wrong_role_fails_the_comparison() {
    let case = synthetic(vec![("(?-u)\\bfoo\\b", Role::Err)]);
    let case = BuiltinCase::new(&case);
    assert_clean(case.check_corpus_text("a {{err:foo}} b\nnothing here\n"));
    assert!(!case.check_corpus_text("a {{warn:foo}} b").is_empty());
    assert!(!case.check_corpus_text("a foo b").is_empty());
    assert!(!case.check_corpus_text("a {{err:fo}}o b").is_empty());
    assert!(
        !case
            .check_corpus_text("a {{err:foo}} {{err:foo}}\nfoo")
            .is_empty()
    );
}

#[test]
fn a_missing_corpus_file_fails() {
    let case = synthetic(vec![("foo", Role::Err)]);
    let problems = BuiltinCase::new(&case).check_corpus();
    assert!(
        problems.iter().any(|p| p.contains("no corpus")),
        "{problems:?}"
    );
}

#[test]
fn the_corpus_parser_reads_markers() {
    let lines = Corpus::parse("# note\n\nplain\n{{err:ERROR}} at {{addr:::1}}:80\n").unwrap();
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[0].text, "plain");
    assert!(lines[0].expected.is_empty());
    assert_eq!(lines[1].number, 4);
    assert_eq!(lines[1].text, "ERROR at ::1:80");
    assert_eq!(
        lines[1].expected,
        vec![(0..5, Role::Err), (9..12, Role::Addr)]
    );
}

#[test]
fn the_corpus_parser_merges_adjacent_spans_of_one_role() {
    let lines = Corpus::parse("{{err:ab}}{{err:cd}}{{warn:ef}} {{warn:gh}}").unwrap();
    assert_eq!(
        lines[0].expected,
        vec![(0..4, Role::Err), (4..6, Role::Warn), (7..9, Role::Warn)]
    );
}

#[test]
fn the_corpus_parser_refuses_bad_markers() {
    for bad in [
        "{{err:open",
        "{{err}}",
        "{{nope:x}}",
        "{{err:}}",
        "caf\u{e9} {{err:x}}",
    ] {
        assert!(Corpus::parse(bad).is_err(), "{bad:?}");
    }
}
