//! Hover tooltips are built by one helper, and every glyph-only control has a name.

use super::GuiSources;

/// How many raw tooltip widgets `line` builds.
fn raw_tooltips(line: &str) -> usize {
    let code = line.split("//").next().unwrap_or_default();
    let calls = code
        .match_indices("tooltip(")
        .filter(|(at, _)| !code[..*at].ends_with(|c: char| c.is_alphanumeric() || c == '_'))
        .count();
    calls + code.matches("Tooltip::new(").count()
}

#[test]
fn only_the_tip_helper_builds_hover_tooltips() {
    let mut offenders = Vec::new();
    for file in GuiSources::files().iter().filter(|file| !file.is_tests()) {
        for (number, line) in file.production().lines().enumerate() {
            if raw_tooltips(line) > 0 {
                offenders.push(format!("{file}:{}", number + 1));
            }
        }
    }

    assert!(
        offenders.is_empty(),
        "hover tooltips must be built with named_button::tip: {offenders:#?}"
    );
}

/// The source of every strings file, to check the glyph and hint pairs.
fn strings_source() -> String {
    GuiSources::strings()
        .into_iter()
        .map(|file| file.text)
        .collect()
}

/// Every glyph-only control has a hint (its name) next to its glyph: `X_GLYPH` needs
/// `X_HINT`.
#[test]
fn every_glyph_string_has_a_name_string() {
    let source = strings_source();
    let mut glyphs = 0;
    for line in source.lines() {
        let Some(rest) = line.strip_prefix("pub const ") else {
            continue;
        };
        let Some(stem) = rest
            .split(':')
            .next()
            .and_then(|n| n.strip_suffix("_GLYPH"))
        else {
            continue;
        };
        glyphs += 1;
        assert!(
            source.contains(&format!("pub const {stem}_HINT: &str")),
            "{stem}_GLYPH has no {stem}_HINT"
        );
    }
    assert!(glyphs >= 8, "the scan found {glyphs} glyph strings");
}
