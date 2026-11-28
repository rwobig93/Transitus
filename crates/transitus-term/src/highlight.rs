//! Regex line highlighting as an overlay layer.
//!
//! A [`HighlightProfile`] (ordered [`HighlightRule`]s) compiles into a
//! [`CompiledProfile`]: one multi-pattern lazy-DFA regex (`regex-automata`'s
//! meta engine, which uses `aho-corasick`/`memchr` prefilters internally)
//! finds which rules occur in a line, and only those rules run their own
//! search to locate the match ranges. Overlapping matches resolve by rule
//! priority (ties go to the earlier rule). Lines with non-ASCII text are
//! scanned with a relaxed copy of that regex when a rule has a Unicode word
//! boundary (see `UnicodeWords`).
//!
//! A [`HighlightEngine`] applies the active profile to rows and keeps the
//! result as per-line [`HighlightSpan`] lists in a layer of its own, keyed by
//! absolute row (see [`Grid::abs_row`]); `Cell` and `Attrs` are never touched,
//! so copy/select keep the original content and a profile change only needs
//! to rebuild spans. Work is limited to lines committed to scrollback since
//! the last call and to rows marked dirty (the visible screen after a profile
//! change), and is bounded by a per-frame [`FrameBudget`]: unprocessed lines
//! stay queued for the next frame.
//!
//! Spans are computed per physical row, so a match cannot cross a soft wrap.
//! After [`Grid::swap_alt`] the caller must run
//! [`HighlightEngine::mark_screen_dirty`], since the visible rows changed
//! without any commit.
//!
//! [`Grid::abs_row`]: crate::grid::Grid::abs_row
//! [`Grid::swap_alt`]: crate::grid::Grid::swap_alt

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::iter;
use std::ops::Range;
use std::sync::Arc;
use std::time::{Duration, Instant};

use regex_automata::meta::Regex;
use regex_automata::nfa::thompson::WhichCaptures;
use regex_automata::util::iter::Searcher;
use regex_automata::util::syntax;
use regex_automata::{Input, Match, MatchKind, PatternSet};
use regex_syntax::hir::{self, Hir, HirKind};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use thiserror::Error;

use crate::cell::{AttrFlags, Attrs, Color};
use crate::grid::{Grapheme, Grid, Row};
use crate::scrollback::Scrollback;

/// Maximum rules in one profile.
pub const MAX_RULES: usize = 256;
/// Maximum pattern length in bytes.
pub const MAX_PATTERN_BYTES: usize = 4096;
/// Maximum candidate matches collected per line; further matches are dropped.
pub const MAX_MATCHES_PER_LINE: usize = 256;
/// Highest capture group a rule may highlight.
pub const MAX_GROUP: usize = 32;
/// Default per-frame highlighting budget.
pub const DEFAULT_FRAME_BUDGET: Duration = Duration::from_millis(2);
/// Maximum lines scanned between budget clock reads; the stride shrinks to one
/// line when lines are slow (see [`FrameBudget::stride`]).
pub const CHECK_STRIDE: usize = 32;

const NEST_LIMIT: u32 = 64;
const RULE_NFA_LIMIT: usize = 1 << 20;
const SET_NFA_LIMIT: usize = 16 << 20;

const BUNDLED_NETWORK_GEAR: &str = include_str!("../profiles/network_gear.toml");

/// Parses and formats the color strings used in profile files: an ANSI name
/// (`red`, `bright-red`, ...), a palette index (`0`-`255`), `#rrggbb` or
/// `default`.
#[derive(Clone, Copy, Debug)]
pub struct ColorSpec;

impl ColorSpec {
    const NAMES: [&'static str; 8] = [
        "black", "red", "green", "yellow", "blue", "magenta", "cyan", "white",
    ];

    pub fn parse(text: &str) -> Result<Color, String> {
        let text = text.trim().to_ascii_lowercase();
        if text == "default" {
            return Ok(Color::Default);
        }
        if let Some(hex) = text.strip_prefix('#') {
            let ok = hex.len() == 6 && hex.bytes().all(|b| b.is_ascii_hexdigit());
            let value = ok.then(|| u32::from_str_radix(hex, 16).ok()).flatten();
            return match value {
                Some(v) => Ok(Color::Rgb((v >> 16) as u8, (v >> 8) as u8, v as u8)),
                None => Err(format!("invalid hex color `{text}`")),
            };
        }
        if let Ok(index) = text.parse::<u8>() {
            return Ok(Color::Indexed(index));
        }
        let (bright, name) = match text.strip_prefix("bright-") {
            Some(rest) => (8, rest),
            None => (0, text.as_str()),
        };
        Self::NAMES
            .iter()
            .position(|n| *n == name)
            .map(|i| Color::Indexed(i as u8 + bright))
            .ok_or_else(|| format!("unknown color `{text}`"))
    }

    pub fn format(color: Color) -> String {
        match color {
            Color::Default => "default".to_owned(),
            Color::Rgb(r, g, b) => format!("#{r:02x}{g:02x}{b:02x}"),
            Color::Indexed(i) if i < 8 => Self::NAMES[usize::from(i)].to_owned(),
            Color::Indexed(i) if i < 16 => format!("bright-{}", Self::NAMES[usize::from(i - 8)]),
            Color::Indexed(i) => i.to_string(),
        }
    }

    fn serialize_opt<S: Serializer>(color: &Option<Color>, s: S) -> Result<S::Ok, S::Error> {
        match color {
            Some(c) => s.serialize_str(&Self::format(*c)),
            None => s.serialize_none(),
        }
    }

    fn deserialize_opt<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Color>, D::Error> {
        Option::<String>::deserialize(d)?
            .map(|s| Self::parse(&s).map_err(serde::de::Error::custom))
            .transpose()
    }
}

/// Visual attributes a rule lays over matched text.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Overlay {
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "ColorSpec::serialize_opt",
        deserialize_with = "ColorSpec::deserialize_opt"
    )]
    pub fg: Option<Color>,
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "ColorSpec::serialize_opt",
        deserialize_with = "ColorSpec::deserialize_opt"
    )]
    pub bg: Option<Color>,
    pub bold: bool,
    pub italic: bool,
    pub underline: bool,
    /// Matched text blinks like SGR 5, so it follows the terminal's blinking-text switch.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub blink: bool,
}

impl Overlay {
    /// Returns `base` with this overlay applied on top; the renderer uses
    /// this so the stored cell attributes stay untouched.
    pub fn apply_to(&self, base: Attrs) -> Attrs {
        let mut flags = base.flags;
        for (on, flag) in [
            (self.bold, AttrFlags::BOLD),
            (self.italic, AttrFlags::ITALIC),
            (self.underline, AttrFlags::UNDERLINE),
            (self.blink, AttrFlags::BLINK),
        ] {
            if on {
                flags.insert(flag);
            }
        }
        Attrs {
            fg: self.fg.unwrap_or(base.fg),
            bg: self.bg.unwrap_or(base.bg),
            flags,
        }
    }
}

/// One highlight rule: a regex and the overlay it applies.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HighlightRule {
    pub name: String,
    pub pattern: String,
    /// Higher wins on overlapping matches.
    #[serde(default)]
    pub priority: i32,
    /// Only this capture group (1-based, at most [`MAX_GROUP`]) of each match is highlighted;
    /// `None` highlights the whole match.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<usize>,
    #[serde(flatten)]
    pub overlay: Overlay,
}

/// A named, ordered rule set (the editable form; see [`CompiledProfile`]).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HighlightProfile {
    pub name: String,
    #[serde(default)]
    pub rules: Vec<HighlightRule>,
}

impl HighlightProfile {
    pub fn from_toml(text: &str) -> Result<Self, toml::de::Error> {
        toml::from_str(text)
    }

    /// The bundled network gear profile (interface state, errors, warnings,
    /// IPv4/IPv6 and MAC addresses).
    #[expect(
        clippy::expect_used,
        reason = "the bundled profile is compile-time data covered by a unit test"
    )]
    pub fn network_gear() -> Self {
        Self::from_toml(BUNDLED_NETWORK_GEAR).expect("bundled network_gear.toml is valid")
    }

    /// Compiles every rule, reporting all invalid rules at once.
    pub fn compile(&self) -> Result<CompiledProfile, ProfileError> {
        if self.rules.len() > MAX_RULES {
            return Err(ProfileError::TooManyRules {
                count: self.rules.len(),
                limit: MAX_RULES,
            });
        }
        let mut errors = Vec::new();
        let mut rules = Vec::with_capacity(self.rules.len());
        let mut hirs = Vec::with_capacity(self.rules.len());
        for (index, rule) in self.rules.iter().enumerate() {
            match CompiledRule::build(rule) {
                Ok((compiled, hir)) => {
                    rules.push(compiled);
                    hirs.push(hir);
                }
                Err(message) => errors.push(RuleError {
                    index,
                    name: rule.name.clone(),
                    pattern: rule.pattern.clone(),
                    message,
                }),
            }
        }
        if !errors.is_empty() {
            return Err(ProfileError::InvalidRules(errors));
        }
        let sets = if hirs.is_empty() {
            None
        } else {
            Some(RuleSets::build(&hirs)?)
        };
        Ok(CompiledProfile {
            name: self.name.clone(),
            rules,
            sets,
        })
    }
}

/// Why one rule failed to compile.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleError {
    /// Position of the rule in the profile.
    pub index: usize,
    pub name: String,
    pub pattern: String,
    pub message: String,
}

impl fmt::Display for RuleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "rule {} `{}` with pattern `{}`: {}",
            self.index, self.name, self.pattern, self.message
        )
    }
}

#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum ProfileError {
    #[error("profile has {count} rules, the limit is {limit}")]
    TooManyRules { count: usize, limit: usize },
    #[error("{} invalid highlight rule(s): {}", .0.len(), .0.iter().map(ToString::to_string).collect::<Vec<_>>().join("; "))]
    InvalidRules(Vec<RuleError>),
    #[error("combined rule set exceeds engine limits: {0}")]
    CombinedBuild(String),
}

#[derive(Clone, Debug)]
struct CompiledRule {
    name: String,
    priority: i32,
    overlay: Overlay,
    regex: Regex,
    /// `regex` without its Unicode word boundaries, when it has any.
    relaxed: Option<Regex>,
    group: Option<usize>,
}

impl CompiledRule {
    /// The compiled rule and its parsed pattern, which the profile's pattern sets reuse.
    fn build(rule: &HighlightRule) -> Result<(Self, Hir), String> {
        if rule.pattern.is_empty() {
            return Err("pattern is empty".to_owned());
        }
        if rule.pattern.len() > MAX_PATTERN_BYTES {
            return Err(format!(
                "pattern is {} bytes, the limit is {MAX_PATTERN_BYTES}",
                rule.pattern.len()
            ));
        }
        let syntax = syntax::Config::new().nest_limit(NEST_LIMIT);
        let mut builder = Regex::builder();
        builder
            .syntax(syntax)
            // A rule only runs once the set scan has seen it match, so a
            // literal prefilter finds nothing the DFA would not; on lines of
            // a few dozen bytes its setup cost outweighs the skipping.
            .configure(
                Regex::config()
                    .nfa_size_limit(Some(RULE_NFA_LIMIT))
                    .auto_prefilter(false),
            );
        let hir = match syntax::parse_with(&rule.pattern, &syntax) {
            Ok(hir) => hir,
            // The builder fails the same way and words the error like its other build errors.
            Err(e) => {
                return Err(builder
                    .build(&rule.pattern)
                    .err()
                    .map_or_else(|| e.to_string(), |e| e.to_string()));
            }
        };
        let regex = builder.build_from_hir(&hir).map_err(|e| e.to_string())?;
        if let Some(group) = rule.group {
            // The implicit group 0 is the whole match.
            let groups = regex.captures_len().saturating_sub(1);
            if group == 0 {
                return Err("group 0 is the whole match; leave the group out instead".to_owned());
            }
            if group > MAX_GROUP {
                return Err(format!(
                    "group {group} is more than the {MAX_GROUP} allowed"
                ));
            }
            if group > groups {
                let plural = if groups == 1 { "" } else { "s" };
                return Err(format!(
                    "group {group} does not exist, the pattern has {groups} group{plural}"
                ));
            }
        }
        let relaxed = if UnicodeWords::present(&hir) {
            // Only the match start is read, so explicit groups and the one-pass engine (built
            // eagerly for groups) are left out to keep compile time down.
            builder.configure(
                Regex::config()
                    .which_captures(WhichCaptures::Implicit)
                    .onepass(false),
            );
            Some(
                builder
                    .build_from_hir(&UnicodeWords::without(&hir))
                    .map_err(|e| e.to_string())?,
            )
        } else {
            None
        };
        let compiled = Self {
            name: rule.name.clone(),
            priority: rule.priority,
            overlay: rule.overlay,
            regex,
            relaxed,
            group: rule.group,
        };
        Ok((compiled, hir))
    }

    /// `input` moved up to the earliest start an exact match can have, or `None` when no match
    /// is left. On a non-ASCII line a Unicode word boundary makes the exact regex's lazy DFA
    /// quit on the first non-ASCII byte it reads and rerun on a slower engine, while `relaxed`
    /// stays on the DFA and its matches are a superset, so its leftmost start bounds the exact
    /// one. Leftmost-first search from that bound returns the same match, often before any
    /// non-ASCII byte is read.
    fn narrow<'h>(input: &Input<'h>, relaxed: &Regex) -> Option<Input<'h>> {
        let start = relaxed.search(input)?.start();
        Some(input.clone().span(start..input.end()))
    }

    /// Adds the spans of this rule (number `rule`) in `text` to `out` until `out` holds
    /// [`MAX_MATCHES_PER_LINE`]; returns whether it is full. An empty match or group is skipped.
    /// A `non_ascii` line narrows each search with the relaxed regex (see [`Self::narrow`]).
    fn push_spans(
        &self,
        rule: usize,
        text: &[u8],
        non_ascii: bool,
        out: &mut Vec<TextSpan>,
    ) -> bool {
        let relaxed = self.relaxed.as_ref().filter(|_| non_ascii);
        let mut searcher = Searcher::new(Input::new(text));
        let Some(group) = self.group else {
            let (mut narrowed, mut all);
            let matches: &mut dyn Iterator<Item = Match> = match relaxed {
                Some(relaxed) => {
                    narrowed = iter::from_fn(|| {
                        searcher.advance(|input| {
                            Ok(Self::narrow(input, relaxed)
                                .and_then(|input| self.regex.search(&input)))
                        })
                    });
                    &mut narrowed
                }
                None => {
                    all = self.regex.find_iter(text);
                    &mut all
                }
            };
            for m in matches {
                if m.is_empty() {
                    continue;
                }
                if out.len() == MAX_MATCHES_PER_LINE {
                    return true;
                }
                out.push(TextSpan {
                    start: m.start(),
                    end: m.end(),
                    rule,
                });
            }
            return false;
        };
        let mut caps = self.regex.create_captures();
        while searcher
            .advance(|input| {
                let narrowed = match relaxed {
                    Some(relaxed) => Self::narrow(input, relaxed),
                    None => Some(input.clone()),
                };
                let Some(input) = narrowed else {
                    return Ok(None);
                };
                self.regex.search_captures(&input, &mut caps);
                Ok(caps.get_match())
            })
            .is_some()
        {
            let Some(span) = caps.get_group(group).filter(|span| !span.is_empty()) else {
                continue;
            };
            if out.len() == MAX_MATCHES_PER_LINE {
                return true;
            }
            out.push(TextSpan {
                start: span.start,
                end: span.end,
                rule,
            });
        }
        false
    }
}

/// Unicode word boundaries (`\b`, `\B`, `\<`, `\b{start}`, ...) in a parsed pattern. The lazy
/// DFA cannot evaluate them: it quits on the first non-ASCII byte and the meta engine reruns
/// the search on a slower one (the PikeVM for a pattern set). Dropping such an assertion only
/// widens what a pattern matches, so the relaxed pattern can bound or rule out exact matches
/// on the DFA.
struct UnicodeWords;

impl UnicodeWords {
    fn present(hir: &Hir) -> bool {
        hir.properties().look_set().contains_word_unicode()
    }

    /// `hir` with every Unicode word boundary replaced by the empty match.
    fn without(hir: &Hir) -> Hir {
        if !Self::present(hir) {
            return hir.clone();
        }
        match hir.kind() {
            HirKind::Look(_) => Hir::empty(),
            HirKind::Repetition(rep) => Hir::repetition(hir::Repetition {
                min: rep.min,
                max: rep.max,
                greedy: rep.greedy,
                sub: Box::new(Self::without(&rep.sub)),
            }),
            HirKind::Capture(cap) => Hir::capture(hir::Capture {
                index: cap.index,
                name: cap.name.clone(),
                sub: Box::new(Self::without(&cap.sub)),
            }),
            HirKind::Concat(subs) => Hir::concat(subs.iter().map(Self::without).collect()),
            HirKind::Alternation(subs) => {
                Hir::alternation(subs.iter().map(Self::without).collect())
            }
            HirKind::Empty | HirKind::Literal(_) | HirKind::Class(_) => hir.clone(),
        }
    }
}

/// The multi-pattern regexes that find which rules occur in a line (pattern `i` is rule `i`).
#[derive(Clone, Debug)]
struct RuleSets {
    /// Every rule as written.
    exact: Regex,
    /// Every rule without its Unicode word boundaries, built only when a rule has one; scans
    /// non-ASCII lines. It finds every rule `exact` finds, and the per-rule search (which keeps
    /// the boundaries) yields no span for the extra ones.
    relaxed: Option<Regex>,
}

impl RuleSets {
    /// Builds the sets from the rules' parsed patterns, in rule order.
    fn build(hirs: &[Hir]) -> Result<Self, ProfileError> {
        let combined = |e: &dyn fmt::Display| ProfileError::CombinedBuild(e.to_string());
        let mut builder = Regex::builder();
        builder.configure(
            Regex::config()
                .match_kind(MatchKind::All)
                .nfa_size_limit(Some(SET_NFA_LIMIT)),
        );
        let exact = builder
            .build_many_from_hir(hirs)
            .map_err(|e| combined(&e))?;
        let relaxed = if hirs.iter().any(UnicodeWords::present) {
            let relaxed: Vec<Hir> = hirs.iter().map(UnicodeWords::without).collect();
            Some(
                builder
                    .build_many_from_hir(&relaxed)
                    .map_err(|e| combined(&e))?,
            )
        } else {
            None
        };
        Ok(Self { exact, relaxed })
    }

    /// Whether `text` takes the relaxed path. ASCII lines keep the exact set, which the lazy
    /// DFA runs without quitting and which flags no extra rules.
    fn relaxes(&self, text: &[u8]) -> bool {
        self.relaxed.is_some() && !text.is_ascii()
    }
}

/// A resolved match as a byte range of the scanned text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TextSpan {
    pub start: usize,
    pub end: usize,
    /// Index of the rule in the profile.
    pub rule: usize,
}

/// Reusable buffers for [`CompiledProfile::match_line`].
#[derive(Debug, Default)]
pub struct MatchScratch {
    patset: Option<PatternSet>,
    candidates: Vec<TextSpan>,
    bounds: Vec<usize>,
}

/// A profile ready to match lines; immutable and cheap to share via `Arc`.
#[derive(Clone, Debug)]
pub struct CompiledProfile {
    name: String,
    rules: Vec<CompiledRule>,
    sets: Option<RuleSets>,
}

impl CompiledProfile {
    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    pub fn rule_name(&self, rule: usize) -> Option<&str> {
        self.rules.get(rule).map(|r| r.name.as_str())
    }

    pub fn overlay(&self, rule: usize) -> Option<Overlay> {
        self.rules.get(rule).map(|r| r.overlay)
    }

    /// Non-overlapping matches in `text`, sorted by start, after priority
    /// resolution. Convenience for one-off use such as a rule test box.
    pub fn spans_in(&self, text: &str) -> Vec<TextSpan> {
        let mut out = Vec::new();
        self.match_line(text, &mut MatchScratch::default(), &mut out);
        out
    }

    /// Like [`spans_in`](Self::spans_in) but reusing `scratch` and `out`.
    pub fn match_line(&self, text: &str, scratch: &mut MatchScratch, out: &mut Vec<TextSpan>) {
        self.match_text(text.as_bytes(), scratch, out);
    }

    /// `text` must be valid UTF-8 (the engine only passes `str` bytes or
    /// ASCII), so offsets stay on character boundaries.
    fn match_text(&self, text: &[u8], scratch: &mut MatchScratch, out: &mut Vec<TextSpan>) {
        out.clear();
        scratch.candidates.clear();
        let Some(sets) = &self.sets else { return };
        let patset = match &mut scratch.patset {
            Some(p) if p.capacity() == self.rules.len() => {
                p.clear();
                p
            }
            slot => slot.insert(PatternSet::new(self.rules.len())),
        };
        let relaxed = sets.relaxes(text);
        let set = match &sets.relaxed {
            Some(set) if relaxed => set,
            _ => &sets.exact,
        };
        set.which_overlapping_matches(&Input::new(text), patset);
        // `take` stops the walk over the profile's rule slots at the last hit
        // instead of probing every remaining slot.
        for pid in patset.iter().take(patset.len()) {
            let rule = pid.as_usize();
            if self.rules[rule].push_spans(rule, text, relaxed, &mut scratch.candidates) {
                break;
            }
        }
        scratch
            .candidates
            .sort_unstable_by_key(|c| (c.start, c.end));
        self.resolve(scratch, out);
    }

    fn precedes(&self, a: &TextSpan, b: &TextSpan) -> bool {
        let (pa, pb) = (self.rules[a.rule].priority, self.rules[b.rule].priority);
        pa > pb || (pa == pb && a.rule < b.rule)
    }

    fn resolve(&self, scratch: &mut MatchScratch, out: &mut Vec<TextSpan>) {
        let candidates = &scratch.candidates;
        if candidates.windows(2).all(|w| w[0].end <= w[1].start) {
            out.extend_from_slice(candidates);
            return;
        }
        let bounds = &mut scratch.bounds;
        bounds.clear();
        bounds.extend(candidates.iter().flat_map(|c| [c.start, c.end]));
        bounds.sort_unstable();
        bounds.dedup();
        for w in bounds.windows(2) {
            let (a, b) = (w[0], w[1]);
            let mut best: Option<&TextSpan> = None;
            for c in candidates.iter().filter(|c| c.start <= a && c.end >= b) {
                if best.is_none_or(|cur| self.precedes(c, cur)) {
                    best = Some(c);
                }
            }
            let Some(best) = best else { continue };
            match out.last_mut() {
                Some(last) if last.rule == best.rule && last.end == a => last.end = b,
                _ => out.push(TextSpan {
                    start: a,
                    end: b,
                    rule: best.rule,
                }),
            }
        }
    }
}

/// The default profile plus an optional per-session override.
#[derive(Clone, Debug, Default)]
pub struct ProfileSelection {
    default: Option<Arc<CompiledProfile>>,
    session: Option<Arc<CompiledProfile>>,
}

impl ProfileSelection {
    pub fn new(default: Option<Arc<CompiledProfile>>) -> Self {
        Self {
            default,
            session: None,
        }
    }

    /// The session override when set, else the default.
    pub fn active(&self) -> Option<&Arc<CompiledProfile>> {
        self.session.as_ref().or(self.default.as_ref())
    }
}

/// A highlight over columns `cols` of one row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HighlightSpan {
    pub cols: Range<usize>,
    /// Index of the winning rule in the active profile.
    pub rule: usize,
    pub overlay: Overlay,
}

/// Wall-clock allowance for one frame's highlighting work.
#[derive(Clone, Copy, Debug)]
pub struct FrameBudget {
    start: Instant,
    limit: Option<Duration>,
}

impl FrameBudget {
    pub fn new(limit: Duration) -> Self {
        Self {
            start: Instant::now(),
            limit: Some(limit),
        }
    }

    pub fn unlimited() -> Self {
        Self {
            start: Instant::now(),
            limit: None,
        }
    }

    pub fn exceeded(&self) -> bool {
        self.limit
            .is_some_and(|limit| self.start.elapsed() >= limit)
    }

    /// Lines that may be scanned before the next clock read: the number of
    /// lines of the average cost so far that fit in the time left, clamped to
    /// `1..=CHECK_STRIDE`. Fast lines keep the full stride; slow lines are
    /// checked every line so a frame stops within about one line of the limit.
    fn stride(scanned: usize, elapsed: Duration, limit: Duration) -> usize {
        let average = elapsed.as_nanos() / scanned.max(1) as u128;
        if average == 0 {
            return CHECK_STRIDE;
        }
        let left = limit.saturating_sub(elapsed).as_nanos();
        (left / average).clamp(1, CHECK_STRIDE as u128) as usize
    }

    /// Decides whether the apply loops stop after `scanned` lines. The clock
    /// is read after the first line and then only when `scanned` reaches
    /// `next_check` (start it at 1), since reads can cost microseconds on
    /// virtualized hosts; between reads this is one integer comparison and an
    /// unlimited budget never reads the clock.
    fn should_stop(&self, scanned: usize, next_check: &mut usize) -> bool {
        if scanned < *next_check {
            return false;
        }
        let Some(limit) = self.limit else {
            *next_check = usize::MAX;
            return false;
        };
        Self::advance(scanned, next_check, self.start.elapsed(), limit)
    }

    /// Clock-read step of [`Self::should_stop`] with the elapsed time given.
    fn advance(scanned: usize, next_check: &mut usize, elapsed: Duration, limit: Duration) -> bool {
        if elapsed >= limit {
            return true;
        }
        *next_check = scanned.saturating_add(Self::stride(scanned, elapsed, limit));
        false
    }
}

impl Default for FrameBudget {
    fn default() -> Self {
        Self::new(DEFAULT_FRAME_BUDGET)
    }
}

/// Result of one `apply_*` call.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ApplyOutcome {
    pub scanned: usize,
    /// Lines still queued because the budget ran out.
    pub deferred: usize,
}

impl ApplyOutcome {
    pub fn is_complete(&self) -> bool {
        self.deferred == 0
    }
}

/// Counters for tests and diagnostics.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EngineStats {
    /// Rows scanned with a profile since the engine was created.
    pub lines_scanned: u64,
}

#[derive(Debug, Default)]
struct LineScratch {
    /// The row's text when it holds anything beyond plain single-column
    /// ASCII (`ascii` false).
    text: String,
    /// The row's text when every column is one single-byte, single-column
    /// character (`ascii` true): byte offsets equal column numbers and
    /// `byte_cols` is not built. This is the common case for device output.
    plain: Vec<u8>,
    ascii: bool,
    /// Column range of the grapheme covering each byte of `text`.
    byte_cols: Vec<(u16, u16)>,
    matcher: MatchScratch,
    matches: Vec<TextSpan>,
}

impl LineScratch {
    fn scan(&mut self, profile: &CompiledProfile, row: &Row) -> Vec<HighlightSpan> {
        self.load(row);
        let haystack = if self.ascii {
            self.plain.as_slice()
        } else {
            self.text.as_bytes()
        };
        if haystack.is_empty() {
            return Vec::new();
        }
        profile.match_text(haystack, &mut self.matcher, &mut self.matches);
        self.matches
            .iter()
            .map(|m| HighlightSpan {
                cols: if self.ascii {
                    m.start..m.end
                } else {
                    usize::from(self.byte_cols[m.start].0)..usize::from(self.byte_cols[m.end - 1].1)
                },
                rule: m.rule,
                overlay: profile.rules[m.rule].overlay,
            })
            .collect()
    }

    fn load(&mut self, row: &Row) {
        // Same extent as `Row::push_text`: wrapped rows include their
        // unstored trailing blanks, minus a wide-character padding column.
        let end = if row.is_wrapped() {
            row.width() - usize::from(row.is_padded())
        } else {
            row.len()
        };
        // Fast path: one byte per column; unstored columns of a wrapped row
        // read as blanks.
        let stored = &row.cells()[..end.min(row.len())];
        self.plain.clear();
        self.plain.resize(end, b' ');
        let mut seen = 0u32;
        for (cell, dst) in stored.iter().zip(&mut self.plain) {
            let probe = cell.ascii_probe();
            seen |= probe;
            *dst = probe as u8;
        }
        self.ascii = seen <= 0x7f;
        if self.ascii {
            return;
        }
        self.text.clear();
        self.byte_cols.clear();
        for col in 0..end {
            let before = self.text.len();
            match row.grapheme(col) {
                Some(Grapheme::Char(c)) => self.text.push(c),
                Some(Grapheme::Cluster(s)) => self.text.push_str(s),
                None => continue,
            }
            let width = row.cell(col).width().max(1);
            let span = (col as u16, (col + width) as u16);
            self.byte_cols
                .resize(self.byte_cols.len() + self.text.len() - before, span);
        }
    }
}

/// Per-session highlight state: the active profile, stored spans and the
/// queue of lines that still need scanning.
#[derive(Debug)]
pub struct HighlightEngine {
    selection: ProfileSelection,
    lines: BTreeMap<u64, Vec<HighlightSpan>>,
    dirty: BTreeSet<u64>,
    /// Next scrollback row (absolute) not yet scanned as committed.
    committed_next: u64,
    screen_stale: bool,
    stats: EngineStats,
    scratch: LineScratch,
}

impl HighlightEngine {
    pub fn new(selection: ProfileSelection) -> Self {
        Self {
            selection,
            lines: BTreeMap::new(),
            dirty: BTreeSet::new(),
            committed_next: 0,
            screen_stale: false,
            stats: EngineStats::default(),
            scratch: LineScratch::default(),
        }
    }

    pub fn selection(&self) -> &ProfileSelection {
        &self.selection
    }

    pub fn active_profile(&self) -> Option<&Arc<CompiledProfile>> {
        self.selection.active()
    }

    pub fn stats(&self) -> EngineStats {
        self.stats
    }

    /// Replaces the default profile.
    pub fn set_default_profile(&mut self, profile: Option<Arc<CompiledProfile>>) {
        self.change_profile(|s| s.default = profile);
    }

    /// Sets or clears this session's override.
    pub fn set_session_override(&mut self, profile: Option<Arc<CompiledProfile>>) {
        self.change_profile(|s| s.session = profile);
    }

    /// Stored spans for absolute row `abs` (empty when nothing matched or
    /// the row has not been scanned).
    pub fn spans(&self, abs: u64) -> &[HighlightSpan] {
        self.lines.get(&abs).map_or(&[], Vec::as_slice)
    }

    /// Queues absolute row `abs` for rescanning; also how the caller asks
    /// for the rows of a scrolled-back viewport after a profile change.
    pub fn mark_dirty(&mut self, abs: u64) {
        self.dirty.insert(abs);
    }

    /// Queues every row of the visible screen.
    pub fn mark_screen_dirty(&mut self) {
        self.screen_stale = true;
    }

    /// Scans `row` as absolute row `abs` now and stores its spans; returns
    /// them. Without an active profile this clears the row's spans.
    pub fn apply_to_line(&mut self, abs: u64, row: &Row) -> &[HighlightSpan] {
        self.dirty.remove(&abs);
        let Some(profile) = self.selection.active() else {
            self.lines.remove(&abs);
            return &[];
        };
        self.stats.lines_scanned += 1;
        let spans = self.scratch.scan(profile, row);
        if spans.is_empty() {
            self.lines.remove(&abs);
            return &[];
        }
        self.lines.entry(abs).insert_entry(spans).into_mut()
    }

    /// Scans rows committed to scrollback since the previous call. Rows the
    /// scrollback already evicted are skipped.
    pub fn apply_committed(&mut self, sb: &Scrollback, budget: &FrameBudget) -> ApplyOutcome {
        self.prune(sb);
        let first = sb.first_abs();
        let end = first + sb.len() as u64;
        self.committed_next = self.committed_next.clamp(first, end);
        let mut outcome = ApplyOutcome::default();
        let mut next_check = 1;
        while self.committed_next < end {
            if budget.should_stop(outcome.scanned, &mut next_check) {
                break;
            }
            let index = (self.committed_next - first) as usize;
            if let Some(row) = sb.get(index) {
                self.apply_to_line(self.committed_next, row);
                outcome.scanned += 1;
            }
            self.committed_next += 1;
        }
        outcome.deferred = (end - self.committed_next) as usize;
        outcome
    }

    /// Rescans queued dirty rows (after a profile change: the visible screen
    /// only, never scrollback). At least one row is scanned per call so
    /// progress is guaranteed; the rest waits for the next frame once the
    /// budget is spent.
    pub fn apply_to_dirty(
        &mut self,
        grid: &Grid,
        sb: &Scrollback,
        budget: &FrameBudget,
    ) -> ApplyOutcome {
        self.prune(sb);
        if std::mem::take(&mut self.screen_stale) {
            self.dirty
                .extend((0..grid.rows()).map(|r| grid.abs_row(sb, r)));
        }
        let mut outcome = ApplyOutcome::default();
        let mut next_check = 1;
        while let Some(abs) = self.dirty.pop_first() {
            let Some(row) = grid.history_row(sb, abs) else {
                continue;
            };
            self.apply_to_line(abs, row);
            outcome.scanned += 1;
            if budget.should_stop(outcome.scanned, &mut next_check) {
                break;
            }
        }
        outcome.deferred = self.dirty.len();
        outcome
    }

    /// Forgets all spans after the row layout changed (a resize/reflow
    /// renumbers absolute rows). Scrollback is not rescanned; the visible
    /// screen is queued.
    pub fn invalidate_layout(&mut self, sb: &Scrollback) {
        self.lines.clear();
        self.dirty.clear();
        self.committed_next = sb.first_abs() + sb.len() as u64;
        self.screen_stale = true;
    }

    fn change_profile(&mut self, update: impl FnOnce(&mut ProfileSelection)) {
        let before = self.selection.active().cloned();
        update(&mut self.selection);
        let unchanged = match (&before, self.selection.active()) {
            (Some(a), Some(b)) => Arc::ptr_eq(a, b),
            (None, None) => true,
            _ => false,
        };
        if !unchanged {
            self.lines.clear();
            self.dirty.clear();
            self.screen_stale = true;
        }
    }

    /// Drops state for rows the scrollback has evicted.
    fn prune(&mut self, sb: &Scrollback) {
        let first = sb.first_abs();
        self.lines = self.lines.split_off(&first);
        self.dirty = self.dirty.split_off(&first);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMIT: Duration = Duration::from_millis(2);

    /// Runs the apply loop's budget protocol against a virtual clock where
    /// every line costs `cost`; returns the lines scanned before it stops.
    fn lines_before_stop(cost: Duration, limit: Duration, total: usize) -> usize {
        let mut next_check = 1;
        let mut scanned = 0;
        while scanned < total {
            scanned += 1;
            if scanned >= next_check
                && FrameBudget::advance(scanned, &mut next_check, cost * scanned as u32, limit)
            {
                break;
            }
        }
        scanned
    }

    #[test]
    fn slow_first_line_checks_every_line() {
        assert_eq!(FrameBudget::stride(1, Duration::from_micros(500), LIMIT), 3);
        assert_eq!(
            FrameBudget::stride(1, Duration::from_micros(1900), LIMIT),
            1
        );
    }

    #[test]
    fn fast_first_line_keeps_the_full_stride() {
        assert_eq!(
            FrameBudget::stride(1, Duration::from_micros(2), LIMIT),
            CHECK_STRIDE
        );
        assert_eq!(FrameBudget::stride(1, Duration::ZERO, LIMIT), CHECK_STRIDE);
    }

    #[test]
    fn stride_is_clamped_to_the_range() {
        assert_eq!(
            FrameBudget::stride(4, Duration::from_micros(200), LIMIT),
            CHECK_STRIDE
        );
        assert_eq!(FrameBudget::stride(1, Duration::from_millis(5), LIMIT), 1);
        assert_eq!(
            FrameBudget::stride(3, Duration::from_micros(1500), LIMIT),
            1
        );
        assert_eq!(
            FrameBudget::stride(1, Duration::from_micros(10), Duration::ZERO),
            1
        );
        assert_eq!(
            FrameBudget::stride(1, Duration::from_micros(10), Duration::from_nanos(1)),
            1
        );
    }

    #[test]
    fn slow_lines_stop_within_a_line_of_the_limit() {
        let cost = Duration::from_micros(400);
        let scanned = lines_before_stop(cost, LIMIT, 1000);
        assert!(
            (5..=6).contains(&scanned),
            "limit crossed at line 5, stopped after {scanned}"
        );
    }

    #[test]
    fn fast_lines_still_check_only_every_stride() {
        let mut next_check = 1;
        assert!(!FrameBudget::advance(
            1,
            &mut next_check,
            Duration::from_micros(1),
            LIMIT
        ));
        assert_eq!(next_check, 1 + CHECK_STRIDE);
    }

    #[test]
    fn unlimited_budget_never_asks_for_a_stop() {
        let budget = FrameBudget::unlimited();
        let mut next_check = 1;
        assert!(!budget.should_stop(1, &mut next_check));
        assert_eq!(next_check, usize::MAX);
        assert!(!budget.should_stop(1_000_000, &mut next_check));
    }

    #[test]
    fn zero_budget_stops_after_the_first_line() {
        let budget = FrameBudget::new(Duration::ZERO);
        let mut next_check = 1;
        assert!(!budget.should_stop(0, &mut next_check));
        assert!(budget.should_stop(1, &mut next_check));
    }

    #[test]
    fn non_ascii_rows_keep_unicode_semantics() {
        let rule = |i: usize, p: &str| HighlightRule {
            name: format!("r{i}"),
            pattern: p.to_owned(),
            priority: i32::try_from(i).unwrap(),
            group: None,
            overlay: Overlay::default(),
        };
        let profile = HighlightProfile {
            name: "t".to_owned(),
            rules: vec![rule(0, r"\w+"), rule(1, r"\bup\b")],
        }
        .compile()
        .expect("test profile compiles");
        let spans = profile.spans_in("caf\u{e9} up");
        let word = &spans[0];
        assert_eq!(
            (word.start, word.end),
            (0, 5),
            "word characters include the accented letter"
        );
        // A Unicode word character next to `up` is not a boundary.
        assert!(profile.spans_in("\u{e9}up").iter().all(|s| s.rule != 1));
        assert!(profile.spans_in("up").iter().any(|s| s.rule == 1));
    }

    /// A profile of `(pattern, group)` rules with priorities 0, 1, 2, 0, ... so overlaps resolve
    /// both by priority and by rule order.
    fn profile_of(rules: &[(&str, Option<usize>)]) -> HighlightProfile {
        HighlightProfile {
            name: "t".to_owned(),
            rules: rules
                .iter()
                .enumerate()
                .map(|(i, (pattern, group))| HighlightRule {
                    name: format!("r{i}"),
                    pattern: (*pattern).to_owned(),
                    priority: i32::try_from(i % 3).unwrap(),
                    group: *group,
                    overlay: Overlay::default(),
                })
                .collect(),
        }
    }

    /// `profile` with one exact set of all patterns for every line, built as the engine did
    /// before non-ASCII lines got the relaxed set.
    fn reference(profile: &HighlightProfile) -> CompiledProfile {
        let mut compiled = profile.compile().expect("profile compiles");
        let patterns: Vec<&str> = profile.rules.iter().map(|r| r.pattern.as_str()).collect();
        let exact = Regex::builder()
            .syntax(syntax::Config::new().nest_limit(NEST_LIMIT))
            .configure(
                Regex::config()
                    .match_kind(MatchKind::All)
                    .nfa_size_limit(Some(SET_NFA_LIMIT)),
            )
            .build_many(&patterns)
            .expect("reference set builds");
        compiled.sets = Some(RuleSets {
            exact,
            relaxed: None,
        });
        compiled
    }

    fn flagged(scratch: &MatchScratch) -> BTreeSet<usize> {
        scratch
            .patset
            .as_ref()
            .map(|p| p.iter().map(|pid| pid.as_usize()).collect())
            .unwrap_or_default()
    }

    fn mixed_rules() -> HighlightProfile {
        profile_of(&[
            (r"\bup\b", None),
            (r"\Bup", None),
            (r"\<err\>", None),
            (r"\b{start}fail", None),
            (r"ed\b{end}", None),
            (r"\b{start-half}x", None),
            (r"y\b{end-half}", None),
            (r"(?-u:\b)down(?-u:\b)", None),
            (r"\w+", None),
            (r"(?i)\bwarn(?:ing)?\b", None),
            (r"\b(\d+)\b", Some(1)),
            ("caf\u{e9}\\b", None),
            (r"\b\p{Han}+\b", None),
            ("[\u{2502}\u{251c}\u{2500}]+", None),
            (r"(?:\bab|cd\b)+", None),
            (r"(?<port>\bGi\d+/\d+\b)", Some(1)),
            (r"\b", None),
            (r"\B", None),
            (r"\b[A-Z]{2,}\b", None),
            (r"[^\s]+\bup", None),
        ])
    }

    fn mixed_corpus() -> Vec<String> {
        let tail = " \u{65e5}\u{672c}\u{8a9e} \u{2502} \u{251c}\u{2500}";
        let mut rows: Vec<String> = [
            "GigabitEthernet0/1 is up, line protocol is up",
            "setup failed: warning up err error ERR",
            "123 abc456 789 abab cdcd x y xy yx",
            "caf\u{e9} up",
            "\u{e9}up",
            "up\u{e9}",
            "\u{e9}up\u{e9}",
            "\u{65e5}\u{672c}up\u{8a9e}",
            "\u{65e5}\u{672c} up \u{8a9e}",
            "up\u{65e5}\u{672c}",
            "\u{2502}up\u{2502} \u{251c}\u{2500}down\u{2500}\u{2524}",
            "e\u{301}up up\u{301} e\u{301} up",
            "\u{1f600}up\u{1f600} \u{1f600} up \u{1f600}",
            "WARNING \u{65e5}\u{672c}\u{8a9e} warn Warnings",
            "Gi0/1 \u{65e5}\u{672c} Gi0/2\u{e9} \u{e9}Gi0/3",
            "caf\u{e9}\u{301} up caf\u{e9}s caf\u{e9}",
            "\u{5931}\u{8d25} failed ed \u{65e5}\u{672c}ed fail\u{e9}",
            "x\u{65e5}\u{672c}x y\u{65e5}\u{672c}y \u{e9}x y\u{e9}",
            "abab\u{65e5}\u{672c}cdcd cd \u{e9}ab",
            "123\u{65e5}\u{672c}456 789 \u{e9}42 42\u{e9}",
            "\u{feff}up \u{a0}up\u{a0} \u{3000}up\u{3000}",
            "\u{d6}err err\u{d6} \u{2502}err\u{2502} down\u{e9}down",
            "MTU\u{65e5} \u{65e5}CRC \u{65e5}\u{672c}\u{8a9e}",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        let gear = [
            "GigabitEthernet0/7 is administratively down, line protocol is down",
            "Internet  10.1.2.3  5  aabb.cc01.0002  ARPA  Vlan12",
            "%LINK-3-UPDOWN: Interface Gi0/4, changed state to down",
            "fe80::1:2 via 2001:db8::3 metric 20",
            "Warning: input error rate on Gi0/9 exceeds threshold, CRC 77",
        ];
        for line in gear {
            rows.push(line.to_owned());
            rows.push(format!("{line}{tail}"));
            rows.push(format!("\u{65e5}{line}\u{8a9e}"));
        }
        rows
    }

    #[test]
    fn relaxed_set_matches_the_single_exact_set() {
        let mut extra_flagged = 0;
        for profile in [HighlightProfile::network_gear(), mixed_rules()] {
            let engine = profile.compile().expect("profile compiles");
            assert!(
                engine.sets.as_ref().is_some_and(|s| s.relaxed.is_some()),
                "{} has Unicode word boundaries",
                profile.name
            );
            let old = reference(&profile);
            for row in mixed_corpus() {
                let (mut new_scratch, mut old_scratch) = Default::default();
                let (mut new_out, mut old_out) = (Vec::new(), Vec::new());
                engine.match_line(&row, &mut new_scratch, &mut new_out);
                old.match_line(&row, &mut old_scratch, &mut old_out);
                assert_eq!(
                    new_scratch.candidates, old_scratch.candidates,
                    "candidates for {row:?}"
                );
                assert_eq!(new_out, old_out, "spans for {row:?}");
                let (new_rules, old_rules) = (flagged(&new_scratch), flagged(&old_scratch));
                assert!(new_rules.is_superset(&old_rules), "rules for {row:?}");
                if row.is_ascii() {
                    assert_eq!(new_rules, old_rules, "ASCII row {row:?} uses the exact set");
                } else {
                    extra_flagged += new_rules.len() - old_rules.len();
                }
            }
        }
        assert!(
            extra_flagged > 0,
            "non-ASCII rows are scanned with the relaxed set"
        );
    }

    #[test]
    fn narrowed_rule_search_finds_the_same_spans() {
        let mut narrowed = 0;
        for profile in [HighlightProfile::network_gear(), mixed_rules()] {
            let engine = profile.compile().expect("profile compiles");
            for (index, rule) in engine.rules.iter().enumerate() {
                narrowed += usize::from(rule.relaxed.is_some());
                for row in mixed_corpus() {
                    let (mut exact, mut relaxed) = (Vec::new(), Vec::new());
                    rule.push_spans(index, row.as_bytes(), false, &mut exact);
                    rule.push_spans(index, row.as_bytes(), true, &mut relaxed);
                    assert_eq!(relaxed, exact, "rule {:?} on {row:?}", profile.rules[index]);
                }
            }
        }
        assert!(narrowed > 0, "boundary rules have a relaxed regex");
    }

    #[test]
    fn syntax_errors_keep_the_builder_message() {
        let nested = format!("{}a{}", "(".repeat(70), ")".repeat(70));
        for pattern in ["(", "a{2,1}", r"\p{NoSuchClass}", nested.as_str()] {
            let expected = Regex::builder()
                .syntax(syntax::Config::new().nest_limit(NEST_LIMIT))
                .build(pattern)
                .expect_err("pattern is invalid")
                .to_string();
            let Err(ProfileError::InvalidRules(errors)) = profile_of(&[(pattern, None)]).compile()
            else {
                panic!("{pattern:?} is a rule error");
            };
            assert_eq!(errors[0].message, expected, "{pattern:?}");
        }
    }

    #[test]
    fn plain_only_and_boundary_only_profiles_match() {
        let plain = profile_of(&[(r"\w+", None), ("[\u{2502}\u{2500}]+", None)])
            .compile()
            .expect("plain profile compiles");
        assert!(plain.sets.as_ref().is_some_and(|s| s.relaxed.is_none()));
        let spans = |p: &CompiledProfile, text| {
            p.spans_in(text)
                .iter()
                .map(|s| (s.start, s.end, s.rule))
                .collect::<Vec<_>>()
        };
        assert_eq!(spans(&plain, "caf\u{e9} \u{2502}"), [(0, 5, 0), (6, 9, 1)]);
        assert_eq!(spans(&plain, "up"), [(0, 2, 0)]);

        let boundary = profile_of(&[(r"\bup\b", None), (r"\Bup", None)])
            .compile()
            .expect("boundary profile compiles");
        assert!(boundary.sets.as_ref().is_some_and(|s| s.relaxed.is_some()));
        assert_eq!(spans(&boundary, "up"), [(0, 2, 0)]);
        assert_eq!(
            spans(&boundary, "\u{65e5} up \u{e9}up"),
            [(4, 6, 0), (9, 11, 1)]
        );
        assert_eq!(spans(&boundary, "\u{e9}u"), []);
    }
}
