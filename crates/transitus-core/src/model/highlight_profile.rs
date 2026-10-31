use bitflags::bitflags;
use serde::ser::SerializeStruct;
use serde::{Deserialize, Serialize, Serializer};

use crate::model::{color_profile::Rgb, id_type};
use crate::profiles::AppendReport;

id_type!(HighlightProfileId, "Unique id of a [`HighlightProfile`].");

bitflags! {
    /// Text style applied to a [`HighlightRule`] match.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(transparent)]
    pub struct TextStyle: u8 {
        const BOLD = 0b0000_0001;
        const UNDERLINE = 0b0000_0010;
        const ITALIC = 0b0000_0100;
        const STRIKETHROUGH = 0b0000_1000;
        const BLINK = 0b0001_0000;
    }
}

/// A named terminal palette colour: an alias of one of the ANSI slots, so it follows the tab's
/// colour profile and the high-contrast palettes like any palette colour.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum HighlightRole {
    Success,
    Warning,
    Danger,
    Info,
}

impl HighlightRole {
    pub const ALL: [HighlightRole; 4] = [
        HighlightRole::Success,
        HighlightRole::Warning,
        HighlightRole::Danger,
        HighlightRole::Info,
    ];

    /// The ANSI palette slot (normal intensity) the role draws with.
    pub const fn palette_index(self) -> u8 {
        match self {
            HighlightRole::Danger => 1,
            HighlightRole::Success => 2,
            HighlightRole::Warning => 3,
            HighlightRole::Info => 6,
        }
    }

    /// The name as stored (`danger`).
    pub const fn name(self) -> &'static str {
        match self {
            HighlightRole::Success => "success",
            HighlightRole::Warning => "warning",
            HighlightRole::Danger => "danger",
            HighlightRole::Info => "info",
        }
    }
}

/// The colour of a [`HighlightRule`]. `Rgb` is stored as `{ r, g, b }` (the only form older
/// builds read); `Palette` as `{ palette = N }` and `Role` as `{ role = "danger" }`. Palette and
/// role colours are drawn from the tab's terminal palette, so they follow colour profiles and
/// the high-contrast themes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HighlightColor {
    /// One of the 16 ANSI palette colours, 0-15.
    Palette(u8),
    Role(HighlightRole),
    #[serde(untagged)]
    Rgb(Rgb),
}

/// The JSON Schema of [`HighlightColor`], with each form a named object so generated typings
/// can name it.
#[cfg(feature = "jsonschema")]
mod color_schema {
    use super::{HighlightRole, Rgb};

    /// A highlight colour: a fixed RGB value, an ANSI palette colour or a theme role. Palette
    /// and role colours follow the tab's colour profile and the high-contrast themes.
    #[derive(schemars::JsonSchema)]
    #[schemars(untagged)]
    #[expect(dead_code, reason = "only describes the stored forms")]
    pub(super) enum HighlightColor {
        Palette(HighlightPaletteColor),
        Role(HighlightRoleColor),
        Rgb(Rgb),
    }

    /// One of the 16 ANSI palette colours.
    #[derive(schemars::JsonSchema)]
    #[schemars(deny_unknown_fields)]
    #[expect(dead_code, reason = "only describes the stored form")]
    pub(super) struct HighlightPaletteColor {
        #[schemars(range(max = 15))]
        palette: u8,
    }

    /// The ANSI palette colour of a theme role.
    #[derive(schemars::JsonSchema)]
    #[schemars(deny_unknown_fields)]
    #[expect(dead_code, reason = "only describes the stored form")]
    pub(super) struct HighlightRoleColor {
        role: HighlightRole,
    }
}

#[cfg(feature = "jsonschema")]
impl schemars::JsonSchema for HighlightColor {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "HighlightColor".into()
    }

    fn json_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        color_schema::HighlightColor::json_schema(generator)
    }
}

impl HighlightColor {
    /// Palette colours are the 16 ANSI ones; a higher index is invalid.
    pub const PALETTE_SIZE: u8 = 16;

    /// The terminal palette slot the colour draws with; `None` for a fixed RGB colour.
    pub const fn palette_index(self) -> Option<u8> {
        match self {
            HighlightColor::Palette(index) => Some(index),
            HighlightColor::Role(role) => Some(role.palette_index()),
            HighlightColor::Rgb(_) => None,
        }
    }

    /// Whether the colour can be stored: a palette index must be one of the 16 ANSI colours.
    pub const fn is_valid(self) -> bool {
        match self {
            HighlightColor::Palette(index) => index < Self::PALETTE_SIZE,
            HighlightColor::Role(_) | HighlightColor::Rgb(_) => true,
        }
    }
}

impl From<Rgb> for HighlightColor {
    fn from(rgb: Rgb) -> Self {
        HighlightColor::Rgb(rgb)
    }
}

/// A single highlight match rule.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
pub struct HighlightRule {
    pub regex: String,
    pub enabled: bool,
    pub fg: Option<HighlightColor>,
    pub bg: Option<HighlightColor>,
    /// Flags joined with ` | `: BOLD, UNDERLINE, ITALIC, STRIKETHROUGH, BLINK; empty for none.
    #[cfg_attr(feature = "jsonschema", schemars(with = "String"))]
    pub style: TextStyle,
    /// The capture group (1-based) of each match that gets the colours and style; none colours
    /// the whole match.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<u32>,
}

impl HighlightRule {
    /// The oldest profile schema version that can read this rule: 2 once it uses a palette or
    /// role colour or a capture group.
    pub fn required_version(&self) -> u32 {
        let rgb_only = [self.fg, self.bg]
            .into_iter()
            .flatten()
            .all(|color| matches!(color, HighlightColor::Rgb(_)));
        if rgb_only && self.group.is_none() {
            1
        } else {
            2
        }
    }
}

/// A named, ordered set of highlight rules. Rules are a `Vec`, not a set:
/// match precedence depends on order, so it must survive a round trip.
///
/// `schema_version` is written as the oldest version that reads the profile: 1 unless a rule
/// uses a palette or role colour or a capture group, so older builds keep reading the profiles
/// they can. An older version reads as the current one (its shape is read as it is).
#[derive(Clone, Debug, PartialEq, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
pub struct HighlightProfile {
    pub id: HighlightProfileId,
    pub name: String,
    pub rules: Vec<HighlightRule>,
    #[serde(deserialize_with = "at_least_current")]
    pub schema_version: u32,
}

impl HighlightProfile {
    /// Current schema version for [`HighlightProfile`], consumed by storage
    /// migrations (2-2). Version 2 added palette and role colours and capture groups; a version 1
    /// file reads unchanged.
    pub const SCHEMA_VERSION: u32 = 2;

    /// The oldest schema version that can read the profile, which is what is written.
    pub fn required_version(&self) -> u32 {
        self.rules
            .iter()
            .map(HighlightRule::required_version)
            .max()
            .unwrap_or(1)
    }

    /// Appends the rules of `from` after this profile's own, in order, leaving out a rule equal
    /// to one this profile holds (or got from `from` already). The length is not checked here.
    pub fn append_rules(&mut self, from: &HighlightProfile) -> AppendReport {
        let mut report = AppendReport::default();
        for rule in &from.rules {
            if self.rules.contains(rule) {
                report.skipped += 1;
            } else {
                self.rules.push(rule.clone());
                report.added += 1;
            }
        }
        report
    }
}

fn at_least_current<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<u32, D::Error> {
    u32::deserialize(deserializer).map(|version| version.max(HighlightProfile::SCHEMA_VERSION))
}

impl Serialize for HighlightProfile {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut state = serializer.serialize_struct("HighlightProfile", 4)?;
        state.serialize_field("id", &self.id)?;
        state.serialize_field("name", &self.name)?;
        state.serialize_field("rules", &self.rules)?;
        state.serialize_field("schema_version", &self.required_version())?;
        state.end()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> HighlightProfile {
        HighlightProfile {
            id: HighlightProfileId::random(),
            name: "Errors and warnings".into(),
            rules: vec![
                HighlightRule {
                    regex: "ERROR".into(),
                    enabled: true,
                    fg: Some(Rgb { r: 255, g: 0, b: 0 }.into()),
                    bg: None,
                    style: TextStyle::BOLD,
                    group: None,
                },
                HighlightRule {
                    regex: "WARN".into(),
                    enabled: true,
                    fg: Some(
                        Rgb {
                            r: 255,
                            g: 165,
                            b: 0,
                        }
                        .into(),
                    ),
                    bg: None,
                    style: TextStyle::BOLD | TextStyle::UNDERLINE,
                    group: None,
                },
                HighlightRule {
                    regex: "DEBUG".into(),
                    enabled: false,
                    fg: None,
                    bg: None,
                    style: TextStyle::empty(),
                    group: None,
                },
            ],
            schema_version: HighlightProfile::SCHEMA_VERSION,
        }
    }

    /// `sample` with a palette foreground and a role background on its first rule.
    fn with_palette_colours() -> HighlightProfile {
        let mut profile = sample();
        profile.rules[0].fg = Some(HighlightColor::Palette(9));
        profile.rules[0].bg = Some(HighlightColor::Role(HighlightRole::Danger));
        profile
    }

    #[test]
    fn round_trips_through_json() {
        let original = sample();

        let json = serde_json::to_string(&original).expect("serialize");
        let reconstructed: HighlightProfile = serde_json::from_str(&json).expect("deserialize");

        assert_eq!(original, reconstructed);
    }

    #[test]
    fn every_colour_form_round_trips_through_json_and_toml() {
        let original = with_palette_colours();

        let json = serde_json::to_string(&original).expect("serialize");
        let toml_text = toml::to_string_pretty(&original).expect("serialize");

        assert!(json.contains(r#""fg":{"palette":9}"#), "{json}");
        assert!(json.contains(r#""bg":{"role":"danger"}"#), "{json}");
        assert!(json.contains(r#""fg":{"r":255,"g":165,"b":0}"#), "{json}");
        assert_eq!(
            serde_json::from_str::<HighlightProfile>(&json).expect("json"),
            original
        );
        assert_eq!(
            toml::from_str::<HighlightProfile>(&toml_text).expect("toml"),
            original
        );
    }

    #[test]
    fn the_inline_toml_forms_parse() {
        let rule: HighlightRule = toml::from_str(
            "regex = \"x\"\nenabled = true\nstyle = \"\"\nfg = { palette = 3 }\nbg = { role = \"info\" }\n",
        )
        .expect("toml");

        assert_eq!(rule.fg, Some(HighlightColor::Palette(3)));
        assert_eq!(rule.bg, Some(HighlightColor::Role(HighlightRole::Info)));
    }

    #[test]
    fn an_unknown_role_or_colour_shape_does_not_parse() {
        for colour in [
            r#"{"role":"nope"}"#,
            r#"{"palette":256}"#,
            r#"{"r":1,"g":2}"#,
        ] {
            assert!(
                serde_json::from_str::<HighlightColor>(colour).is_err(),
                "{colour}"
            );
        }
    }

    #[test]
    fn only_palette_and_role_colours_need_version_2() {
        let rgb_only = sample();
        let palette = with_palette_colours();
        let mut role_only = sample();
        role_only.rules[2].bg = Some(HighlightColor::Role(HighlightRole::Success));

        assert_eq!(rgb_only.required_version(), 1);
        assert_eq!(palette.required_version(), 2);
        assert_eq!(role_only.required_version(), 2, "a disabled rule counts");
        let written: serde_json::Value = serde_json::to_value(&palette).expect("serialize");
        assert_eq!(written["schema_version"], 2);
        let written: serde_json::Value = serde_json::to_value(&rgb_only).expect("serialize");
        assert_eq!(written["schema_version"], 1);
    }

    #[test]
    fn roles_alias_the_normal_intensity_ansi_slots() {
        let slots: Vec<u8> = HighlightRole::ALL
            .into_iter()
            .map(HighlightRole::palette_index)
            .collect();

        assert_eq!(slots, [2, 3, 1, 6]);
        assert_eq!(HighlightColor::Rgb(Rgb::default()).palette_index(), None);
        assert_eq!(HighlightColor::Palette(12).palette_index(), Some(12));
        assert!(HighlightColor::Palette(15).is_valid());
        assert!(!HighlightColor::Palette(16).is_valid());
    }

    #[test]
    fn a_group_round_trips_needs_version_2_and_is_left_out_when_unset() {
        let mut grouped = sample();
        grouped.rules[1].group = Some(2);

        let json = serde_json::to_string(&grouped).expect("serialize");
        let toml_text = toml::to_string_pretty(&grouped).expect("serialize");
        let plain = toml::to_string_pretty(&sample()).expect("serialize");

        assert_eq!(json.matches(r#""group":2"#).count(), 1, "{json}");
        assert!(!plain.contains("group"), "{plain}");
        assert_eq!(grouped.required_version(), 2);
        assert_eq!(
            serde_json::from_str::<HighlightProfile>(&json).expect("json"),
            grouped
        );
        assert_eq!(
            toml::from_str::<HighlightProfile>(&toml_text).expect("toml"),
            grouped
        );
    }

    #[test]
    fn an_older_version_reads_as_current_and_a_newer_one_is_kept() {
        let mut json = serde_json::to_value(sample()).expect("serialize");
        assert_eq!(json["schema_version"], 1);

        let read: HighlightProfile = serde_json::from_value(json.clone()).expect("v1");
        assert_eq!(read.schema_version, HighlightProfile::SCHEMA_VERSION);
        json["schema_version"] = 9.into();
        let read: HighlightProfile = serde_json::from_value(json).expect("v9");
        assert_eq!(
            read.schema_version, 9,
            "a newer version is left for the caller to refuse"
        );
    }

    /// Regression test against accidentally swapping the ordered `Vec` for
    /// a `HashSet`/`HashMap`, which would silently drop match precedence.
    #[test]
    fn preserves_rule_order_through_round_trip() {
        let original = sample();
        let expected_order: Vec<String> = original.rules.iter().map(|r| r.regex.clone()).collect();

        let json = serde_json::to_string(&original).expect("serialize");
        let reconstructed: HighlightProfile = serde_json::from_str(&json).expect("deserialize");
        let actual_order: Vec<String> = reconstructed
            .rules
            .iter()
            .map(|r| r.regex.clone())
            .collect();

        assert_eq!(actual_order, expected_order);
    }

    fn rule(regex: &str) -> HighlightRule {
        HighlightRule {
            regex: regex.into(),
            enabled: true,
            fg: None,
            bg: None,
            style: TextStyle::empty(),
            group: None,
        }
    }

    fn profile_of(regexes: &[&str]) -> HighlightProfile {
        HighlightProfile {
            rules: regexes.iter().map(|regex| rule(regex)).collect(),
            ..sample()
        }
    }

    fn regexes(profile: &HighlightProfile) -> Vec<&str> {
        profile.rules.iter().map(|r| r.regex.as_str()).collect()
    }

    #[test]
    fn append_rules_skips_equal_rules_and_keeps_order() {
        let mut target = profile_of(&["A", "B"]);

        let report = target.append_rules(&profile_of(&["B", "C"]));

        assert_eq!(regexes(&target), ["A", "B", "C"]);
        assert_eq!(
            report,
            AppendReport {
                added: 1,
                skipped: 1
            }
        );
    }

    #[test]
    fn append_rules_adds_a_rule_with_the_same_regex_but_another_colour() {
        let mut target = profile_of(&["A"]);
        let mut recoloured = rule("A");
        recoloured.fg = Some(Rgb { r: 1, g: 2, b: 3 }.into());
        let source = HighlightProfile {
            rules: vec![recoloured.clone()],
            ..sample()
        };

        let report = target.append_rules(&source);

        assert_eq!(target.rules, [rule("A"), recoloured]);
        assert_eq!(report.added, 1);
        assert_eq!(report.skipped, 0);
    }

    #[test]
    fn append_rules_from_an_empty_profile_adds_nothing() {
        let mut target = profile_of(&["A"]);

        let report = target.append_rules(&profile_of(&[]));

        assert_eq!(regexes(&target), ["A"]);
        assert_eq!(report, AppendReport::default());
    }

    #[test]
    fn appending_the_same_profile_twice_adds_nothing_the_second_time() {
        let mut target = profile_of(&["A"]);
        let source = profile_of(&["B", "C"]);
        target.append_rules(&source);

        let report = target.append_rules(&source);

        assert_eq!(regexes(&target), ["A", "B", "C"]);
        assert_eq!(
            report,
            AppendReport {
                added: 0,
                skipped: 2
            }
        );
    }
}
