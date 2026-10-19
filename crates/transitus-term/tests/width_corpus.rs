//! Width corpus: every entry is one grapheme cluster and its expected cell
//! width under the crate rule (unicode-width string width of the whole
//! cluster, clamped to 2; 0 means it takes no cell). Each entry is checked
//! both against `cluster_width` and by printing it into a grid char by char.

use transitus_term::cell::{cluster_width, is_single_grapheme};
use transitus_term::grid::{Grapheme, Grid};
use transitus_term::scrollback::Scrollback;

const CORPUS: &[(&str, &str, usize)] = &[
    // ASCII and CJK
    ("latin a", "a", 1),
    ("cjk ideograph", "中", 2),
    ("hangul syllable", "가", 2),
    ("hiragana", "あ", 2),
    ("fullwidth latin", "Ａ", 2),
    ("halfwidth katakana", "ｱ", 1),
    // Combining marks
    ("e + acute", "e\u{301}", 1),
    ("a + diaeresis + macron", "a\u{308}\u{304}", 1),
    ("cjk + combining", "中\u{301}", 2),
    ("hangul jamo LVT", "\u{1100}\u{1161}\u{11A8}", 2),
    // U+093F is a spacing mark (gc=Mc, not Grapheme_Extend): width 1 of its own.
    ("devanagari ki", "\u{915}\u{93F}", 2),
    ("devanagari conjunct ksi", "\u{915}\u{94D}\u{937}\u{93F}", 2),
    // Emoji presentation
    ("emoji default", "😀", 2),
    ("text-default heart", "\u{2764}", 1),
    ("heart + VS16", "\u{2764}\u{FE0F}", 2),
    ("smiley + VS15", "\u{263A}\u{FE0E}", 1),
    (
        "watch + VS15 (standardized text sequence)",
        "\u{231A}\u{FE0E}",
        1,
    ),
    // U+1F600 has no standardized variation sequence, so VS15 does not narrow it.
    (
        "grinning + VS15 (no standardized sequence)",
        "😀\u{FE0E}",
        2,
    ),
    ("modifier sequence", "👍🏽", 2),
    // ZWJ sequences
    ("family", "👨\u{200D}👩\u{200D}👧\u{200D}👦", 2),
    ("rainbow flag", "🏳\u{FE0F}\u{200D}🌈", 2),
    ("heart on fire", "\u{2764}\u{FE0F}\u{200D}🔥", 2),
    ("technologist", "👩\u{200D}💻", 2),
    ("astronaut with tone", "🧑🏽\u{200D}🚀", 2),
    // Flags and keycaps
    ("flag US", "🇺🇸", 2),
    ("flag JP", "🇯🇵", 2),
    (
        "flag Scotland tag sequence",
        "🏴\u{E0067}\u{E0062}\u{E0073}\u{E0063}\u{E0074}\u{E007F}",
        2,
    ),
    ("lone regional indicator (UCD EAW=N)", "🇺", 1),
    ("keycap hash", "#\u{FE0F}\u{20E3}", 2),
    ("keycap one", "1\u{FE0F}\u{20E3}", 2),
    // U+1FADD PICKLE: new in Unicode/Emoji 18.0 (per
    // https://unicode.org/Public/18.0.0/ucd/emoji/emoji-data.txt, "E18.0 ...
    // pickle"), Emoji_Presentation. Measured width 1 with the UCD 17.0.0
    // tables (unicode-width 0.2.2 from crates.io) before this crate's UCD
    // 18.0.0 bump; width 2 after.
    ("pickle (new in Unicode 18.0)", "\u{1FADD}", 2),
    // East Asian Ambiguous (UCD EAW=A): narrow under the non-CJK rule
    ("plus-minus (EAW=A)", "\u{00B1}", 1),
    ("degree (EAW=A)", "\u{00B0}", 1),
    ("circled digit one (EAW=A)", "\u{2460}", 1),
    ("black square (EAW=A)", "\u{25A0}", 1),
    ("greek alpha (EAW=A)", "\u{03B1}", 1),
    ("cyrillic a (EAW=A)", "\u{0430}", 1),
    // Zero width
    ("zero width space", "\u{200B}", 0),
];

#[test]
fn corpus_entries_are_single_clusters() {
    for (name, text, _) in CORPUS {
        assert!(is_single_grapheme(text), "{name}: not one grapheme cluster");
    }
}

#[test]
fn cluster_width_matches_corpus() {
    let failures: Vec<String> = CORPUS
        .iter()
        .filter(|(_, text, expected)| cluster_width(text) != *expected)
        .map(|(name, text, expected)| {
            format!("{name}: expected {expected}, got {}", cluster_width(text))
        })
        .collect();
    assert!(failures.is_empty(), "{failures:#?}");
}

#[test]
fn grid_placement_matches_corpus_when_fed_char_by_char() {
    let mut failures = Vec::new();
    for (name, text, expected) in CORPUS {
        let mut grid = Grid::new(2, 10);
        let mut sb = Scrollback::default();
        grid.print(&mut sb, '|');
        for c in text.chars() {
            let mut buf = [0u8; 4];
            grid.write(&mut sb, c.encode_utf8(&mut buf));
        }
        let advanced = grid.cursor().col - 1;
        let row = grid.row(0).expect("row");
        let stored_ok = if *expected == 0 {
            row.text() == format!("|{text}")
        } else {
            row.grapheme(1).map(|g| g.to_string()) == Some((*text).to_string())
                && row.cell(1).width() == *expected
        };
        if advanced != *expected || !stored_ok {
            failures.push(format!(
                "{name}: expected {expected} cols, advanced {advanced}, row {:?}",
                row.text()
            ));
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

#[test]
fn mixed_line_columns_add_up() {
    let mut grid = Grid::new(2, 20);
    let mut sb = Scrollback::default();
    grid.write(&mut sb, "a中👨\u{200D}👩\u{200D}👧🇺🇸e\u{301}");
    assert_eq!(grid.cursor().col, 8);
    let row = grid.row(0).expect("row");
    assert_eq!(
        row.grapheme(3),
        Some(Grapheme::Cluster("👨\u{200D}👩\u{200D}👧"))
    );
    assert!(row.cell(4).is_spacer());
}
