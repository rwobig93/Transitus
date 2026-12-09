use serde::{Deserialize, Serialize};

use crate::model::{
    ColorProfileId, FontFamily, HighlightProfileId, InheritUnit, KeepaliveProfileId,
    KeyMappingProfileId, ProfileChoice, WordDelimiters,
};
use crate::tab_title::TabTitle;

/// Whether a session writes its transcript to a log file. File format: the variants serialize as
/// lowercase names.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum SessionLogging {
    /// Inherit: the protocol profile decides, then the administrator policy default when one is
    /// set, then off.
    #[default]
    Inherit,
    /// Never log this session.
    Off,
    /// Always log this session.
    On,
}

/// Per-session choices. The profiles, logging, input, blink, scrollback and typography choices
/// apply to SSH, Telnet and serial sessions, the word delimiters to SSH and Telnet; the tab title
/// applies to every protocol. Every choice inherits while unset: a `None` choice,
/// [`SessionLogging::Inherit`], empty [`WordDelimiters`] or [`FontFamily`] and an inheriting
/// [`TabTitle`] take the value of the session's protocol profile (the protocol default profile
/// when it names none), then the administrator policy default, Settings > Appearance for the
/// typography, or the built-in baseline.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
#[serde(default)]
pub struct TerminalSettings {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub color_profile: Option<ProfileChoice<ColorProfileId>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub highlight_profile: Option<ProfileChoice<HighlightProfileId>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub keepalive_profile: Option<ProfileChoice<KeepaliveProfileId>>,
    /// The key mapping of the terminal; unset follows the protocol profile, then the built-in
    /// `Default` mapping, which binds nothing.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_mapping_profile: Option<ProfileChoice<KeyMappingProfileId>>,
    pub logging: SessionLogging,
    /// Copy a selection to the clipboard as soon as it is made.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub copy_on_select: Option<bool>,
    /// Ask before pasting text that contains a line break.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub confirm_multiline_paste: Option<bool>,
    /// On a full-screen program without mouse reporting, the wheel sends cursor up/down keys.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alternate_scroll: Option<bool>,
    /// Whether the cursor blinks; unset follows the protocol profile, then on.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cursor_blink: Option<bool>,
    /// Whether text a program marks as blinking is drawn blinking; unset follows the protocol
    /// profile, then on.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text_blink: Option<bool>,
    /// Lines of scrollback history; unset follows the protocol profile, then 10,000. A value
    /// above the maximum is kept as written and clamped when used.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scrollback_lines: Option<u32>,
    /// The characters that end a word on a double-click (SSH and Telnet); empty follows the
    /// protocol profile, then [`DEFAULT_WORD_DELIMITERS`](crate::model::DEFAULT_WORD_DELIMITERS).
    #[serde(skip_serializing_if = "InheritUnit::is_unset")]
    pub word_delimiters: WordDelimiters,
    /// The terminal font family; empty follows the protocol profile, then Settings > Appearance.
    #[serde(skip_serializing_if = "InheritUnit::is_unset")]
    pub font_family: FontFamily,
    /// The font size in pixels; unset follows the protocol profile, then Settings > Appearance.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub font_size: Option<f32>,
    /// The line height as a multiple of the font's; unset follows the protocol profile, then
    /// Settings > Appearance.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line_height: Option<f32>,
    /// Extra pixels after each glyph; unset follows the protocol profile, then Settings >
    /// Appearance.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub letter_spacing: Option<f32>,
    /// Bold text takes the bright colour; unset follows the protocol profile, then Settings >
    /// Appearance.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bold_is_bright: Option<bool>,
    /// Bold text uses the bold weight; unset follows the protocol profile, then Settings >
    /// Appearance.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bold_uses_bold_weight: Option<bool>,
    /// What the tab shows; nothing is stored while it inherits.
    #[serde(skip_serializing_if = "TabTitle::is_default")]
    pub tab_title: TabTitle,
    /// Scripts, the command line and the automation API may not read this session's tab text
    /// (screen, scrollback, waits and command output). Set on the session only, never inherited
    /// from a profile; nothing is stored while scripts may read.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub scripts_read_blocked: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_old_session_terminal_table_loads_with_every_typography_unit_unset() {
        let old: TerminalSettings =
            toml::from_str("logging = \"on\"\nscrollback_lines = 500\n").expect("old table loads");
        assert!(old.font_family.is_unset());
        assert_eq!(
            (
                old.font_size,
                old.line_height,
                old.letter_spacing,
                old.bold_is_bright,
                old.bold_uses_bold_weight
            ),
            (None, None, None, None, None)
        );
        let written = toml::to_string(&old).expect("write");
        for key in [
            "font_family",
            "font_size",
            "line_height",
            "letter_spacing",
            "bold_is_bright",
            "bold_uses_bold_weight",
        ] {
            assert!(!written.contains(key), "{key} written: {written}");
        }
    }
}
