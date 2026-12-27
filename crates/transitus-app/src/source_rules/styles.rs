//! Controls are styled by the shared components, not by hand.

use std::collections::BTreeMap;

use super::GuiSources;

/// Files that may still style controls by hand, as (path below `src/`, why); an entry ending
/// in `/` covers a directory. An entry whose file has no flagged line fails the scan.
const ALLOWED: &[(&str, &str)] = &[
    (
        "widgets/named_button.rs",
        "the widget's default style is the ghost button",
    ),
    (
        "title_bar.rs",
        "window chrome buttons carry their own states",
    ),
];

/// What a source line may not contain outside `style.rs` and this module.
struct StyleScan;

impl StyleScan {
    const BUTTON_STYLES: [&'static str; 5] = [
        "style::button_primary",
        "style::button_secondary",
        "style::button_danger",
        "style::button_ghost",
        "style::button_header",
    ];
    const TITLE_SIZES: [&'static str; 8] = ["15", "16", "18", "20", "15.0", "16.0", "18.0", "20.0"];
    const OTHER: [&'static str; 5] = [
        "TITLE_SIZE",
        "fn small_button",
        "fn key_small",
        "fn small_key_button",
        "text::secondary",
    ];

    /// True when the code of `line` styles a control or text outside the shared components.
    fn flags(line: &str) -> bool {
        let code = line.split("//").next().unwrap_or_default();
        Self::BUTTON_STYLES
            .iter()
            .chain(&Self::OTHER)
            .any(|pattern| code.contains(pattern))
            || code.match_indices(".size(").any(|(at, found)| {
                let rest = &code[at + found.len()..];
                rest.split(')')
                    .next()
                    .is_some_and(|size| Self::TITLE_SIZES.contains(&size.trim()))
            })
    }

    /// Flagged line numbers per file, keyed by its path.
    fn scan() -> BTreeMap<String, Vec<usize>> {
        let mut found = BTreeMap::new();
        for file in GuiSources::files() {
            if file.path == "style.rs" || file.path.starts_with("widgets/ui/") || file.is_tests() {
                continue;
            }
            let lines: Vec<usize> = file
                .production()
                .lines()
                .enumerate()
                .filter(|(_, line)| Self::flags(line))
                .map(|(number, _)| number + 1)
                .collect();
            if !lines.is_empty() {
                found.insert(file.path, lines);
            }
        }
        found
    }
}

fn allowed(name: &str) -> bool {
    ALLOWED.iter().any(|(entry, _)| name.starts_with(entry))
}

#[test]
fn no_source_file_styles_controls_ad_hoc() {
    let found = StyleScan::scan();

    let offenders: Vec<String> = found
        .iter()
        .filter(|(name, _)| !allowed(name))
        .flat_map(|(name, lines)| lines.iter().map(move |line| format!("{name}:{line}")))
        .collect();
    assert!(
        offenders.is_empty(),
        "use the components in widgets::ui and the tokens in style.rs: {offenders:#?}"
    );

    let stale: Vec<&str> = ALLOWED
        .iter()
        .map(|(entry, _)| *entry)
        .filter(|entry| !found.keys().any(|name| name.starts_with(entry)))
        .collect();
    assert!(
        stale.is_empty(),
        "these files no longer style controls by hand, drop them from ALLOWED: {stale:?}"
    );
}

#[test]
fn the_style_scan_recognises_each_pattern() {
    // Guards the scanner itself: if a pattern stopped matching, the scan above would pass
    // vacuously.
    for line in [
        ".style(style::button_primary)",
        "control.style(crate::style::button_ghost)",
        "style::button_danger(theme, status)",
        "const TITLE_SIZE: f32 = 18.0;",
        "text(title).size(18)",
        "text(title).size(16.0)",
        "fn small_button<'a>(label: &str) -> Element<'a, Message> {",
        "fn key_small<'a>(label: &str) -> KeyButton<'a, Message> {",
        "fn small_key_button(label: &str)",
        "text(label).style(text::secondary)",
    ] {
        assert!(StyleScan::flags(line), "`{line}` should be flagged");
    }
    for line in [
        ".style(ButtonKind::Primary.style())",
        "named_button(label)",
        "text(title).size(style::TEXT_TITLE)",
        "text(label).size(13)",
        "text(label).size(150)",
        "// .style(style::button_primary)",
        ".style(theme::secondary_text)",
    ] {
        assert!(!StyleScan::flags(line), "`{line}` should not be flagged");
    }
}
