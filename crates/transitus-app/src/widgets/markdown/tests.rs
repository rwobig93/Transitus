use iced::keyboard::key::Named;

use super::document::{BlockKind, Link, SpanStyle};
use super::*;
use crate::theme::{Derived, ThemeCatalog, floor};
use crate::widgets::test_support::modal::Ui;

const MAX: usize = 16 * 1024;
const ALLOWED: &str = "https://example.org/releases/v1";

fn parse(source: &str) -> Option<MarkdownDoc> {
    MarkdownDoc::parse(source, MAX, |url| url.contains("/releases/"))
}

#[test]
fn headings_lists_bold_and_code_become_blocks() {
    let doc = parse(
        "## Fixes\n\n- **ssh:** keep `known_hosts`\n  - *nested*\n\n1. one\n2. two\n\n\
         ```\nlet x = 1;\n```\n\n---\n\n> quoted",
    )
    .expect("a document");
    let item = |depth, marker: &str| BlockKind::Item {
        depth,
        marker: marker.to_owned(),
    };
    let kinds: Vec<_> = doc
        .blocks()
        .iter()
        .map(|block| block.kind.clone())
        .collect();
    assert_eq!(
        kinds,
        [
            BlockKind::Heading(2),
            item(1, "\u{2022}"),
            item(2, "\u{2022}"),
            item(1, "1."),
            item(1, "2."),
            BlockKind::Code,
            BlockKind::Rule,
            BlockKind::Paragraph,
        ]
    );
    let styles: Vec<_> = doc.blocks()[1]
        .spans
        .iter()
        .map(|span| (span.style, span.text.as_str()))
        .collect();
    assert_eq!(
        styles,
        [
            (SpanStyle::Strong, "ssh:"),
            (SpanStyle::Text, " keep "),
            (SpanStyle::Code, "known_hosts"),
        ]
    );
    assert_eq!(doc.blocks()[2].spans[0].style, SpanStyle::Emphasis);
    assert_eq!(
        doc.text(),
        "Fixes\nssh: keep known_hosts\nnested\none\ntwo\nlet x = 1;\n\nquoted"
    );
}

#[test]
fn hostile_markdown_stays_inert() {
    for source in [
        "<script>alert(1)</script>",
        "text <img src=x onerror=alert(1)>",
        "![x](https://evil.example/releases/x.png)",
        "[a](javascript:alert(1)) [b](file:///etc/passwd) [c](http://example.org/releases/)",
        "[refused](https://evil.example/x) <https://evil.example/y>",
        "a&#x202E;gnp.exe \u{202e} \0 \x1b[2J &#0; &#27;",
        "[unclosed](https://example.org/releases/ **bold [x]( ```\nfence",
        "~~struck~~ | a | b |\n|---|---|\n\n[^1]",
    ] {
        let doc = parse(source).expect(source);
        assert!(
            !doc.text()
                .chars()
                .any(|c| c == '\u{202e}' || (c.is_control() && c != '\n')),
            "{source:?}"
        );
        if !source.starts_with("![") {
            assert!(doc.links().is_empty(), "{source:?}: {:?}", doc.links());
        }
    }
    let image = parse("![x](https://evil.example/releases/x.png)").expect("alt text");
    assert_eq!(image.text(), "x");
    assert!(image.links().is_empty());
    let html = parse("<script>alert(1)</script>").expect("shown as text");
    assert_eq!(html.text(), "<script>alert(1)</script>");
    let inline = parse("a <b>c</b>").expect("shown as text");
    assert_eq!(inline.text(), "a <b>c</b>");
    // Deep nesting neither recurses nor grows the drawn depth.
    assert_eq!(parse(&">".repeat(2000)), None);
    assert!(parse(&format!("{} deep", ">".repeat(2000))).is_some());
    let lists: String = (0..80)
        .map(|at| format!("{}- x\n", "  ".repeat(at)))
        .collect();
    let doc = parse(&lists).expect("a list");
    assert!(
        doc.blocks()
            .iter()
            .all(|block| matches!(block.kind, BlockKind::Item { depth: 1..=3, .. }))
    );
    let _ = parse(&"- ".repeat(2000));
}

#[test]
fn comments_and_blank_text_leave_nothing_to_show() {
    for source in [
        "",
        "   \n\n",
        "<!-- note -->",
        "<!-- a -->\n<!-- b -->",
        "---",
    ] {
        assert_eq!(parse(source), None, "{source:?}");
    }
    assert!(parse("<!-- a --> <script>x</script>").is_some());
}

#[test]
fn input_over_the_byte_or_block_limit_is_refused() {
    assert!(parse(&"a".repeat(MAX)).is_some());
    assert_eq!(parse(&"a".repeat(MAX + 1)), None);
    assert!(parse(&"a\n\n".repeat(500)).is_some());
    assert_eq!(parse(&"a\n\n".repeat(501)), None);
    let link = format!("[x]({ALLOWED}) ");
    assert!(parse(&link.repeat(20)).is_some());
    assert_eq!(parse(&link.repeat(21)), None);
}

#[test]
fn an_accepted_link_is_a_focusable_button_and_reports_its_url() {
    let doc = parse(&format!("see [the notes]({ALLOWED}) here")).expect("a document");
    assert_eq!(doc.text(), "see the notes here");
    assert_eq!(
        doc.links(),
        [&Link {
            label: "the notes".to_owned(),
            url: ALLOWED.to_owned(),
        }]
    );
    let mut ui = Ui::new(MarkdownView::view(&doc, |url| url));
    assert_eq!(ui.focusables().len(), 1);
    ui.tab();
    assert_eq!(ui.tap(Named::Enter), [ALLOWED]);
}

#[test]
fn text_and_links_meet_the_contrast_floor_in_the_four_built_in_themes() {
    let catalog = ThemeCatalog::builtin();
    assert_eq!(catalog.themes().len(), 4);
    for theme in catalog.themes() {
        let theme = theme.iced();
        let floor = if Derived::high_contrast(&theme) {
            floor::HIGH_TEXT
        } else {
            floor::TEXT
        };
        let fill = Derived::raised_fill(&theme);
        for color in [theme.palette().text, Derived::link_text(&theme)] {
            assert!(
                color.relative_contrast(fill) >= floor,
                "{color:?} on {fill:?}"
            );
        }
    }
}
