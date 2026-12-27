//! What the strings of the app must be: every text a widget shows comes from a strings module,
//! and labels are in sentence case.

use super::GuiSources;

/// Widget constructors that take user-visible text. A string literal as their first argument
/// means the text bypassed this catalog.
const TEXT_CONSTRUCTORS: [&str; 7] = [
    "text(\"",
    "button(\"",
    "checkbox(\"",
    "toggler(\"",
    "text_input(\"",
    "Text::new(\"",
    "tooltip(\"",
];

/// True when `ctor` starts at an identifier boundary, so `named_button("` does not count as `button("`.
fn calls_constructor(code: &str, ctor: &str) -> bool {
    code.match_indices(ctor).any(|(at, _)| {
        code[..at]
            .chars()
            .next_back()
            .is_none_or(|prev| !(prev.is_ascii_alphanumeric() || prev == '_'))
    })
}

#[test]
fn no_source_file_passes_a_string_literal_to_a_text_widget() {
    let mut offenders = Vec::new();
    for file in GuiSources::files()
        .iter()
        .filter(|file| !file.is_strings() && !file.is_tests())
    {
        // The trailing test module may use literals freely.
        for (number, line) in file.production().lines().enumerate() {
            let code = line.split("//").next().unwrap_or_default();
            if TEXT_CONSTRUCTORS
                .iter()
                .any(|ctor| calls_constructor(code, ctor))
            {
                offenders.push(format!("{file}:{}", number + 1));
            }
        }
    }

    assert!(
        offenders.is_empty(),
        "user-facing text must come from the strings module: {offenders:#?}"
    );
}

#[test]
fn the_source_scan_recognises_an_inline_literal() {
    // Guards the scanner itself: if the constructor list stopped matching, the scan above
    // would pass vacuously.
    let flagged = |line: &str| {
        TEXT_CONSTRUCTORS
            .iter()
            .any(|ctor| calls_constructor(line, ctor))
    };
    for line in [
        r#"let label = text("Inline");"#,
        r#"let name = iced::widget::Text::new("x");"#,
        r#"column![button("x")]"#,
    ] {
        assert!(flagged(line), "`{line}` should be flagged");
    }
    for line in [r#"named_button("x")"#, r#"my_text("x")"#, r#"context("x")"#] {
        assert!(!flagged(line), "`{line}` should not be flagged");
    }
}

/// Words that keep their capital inside a label: proper nouns, products and acronyms.
const LABEL_CAPITALISED_WORDS: &[&str] = &[
    "Transitus",
    "NetBox",
    "RDP",
    "VNC",
    "SSH",
    "SFTP",
    "FTP",
    "FTPS",
    "GPU",
    "KeePass",
    "Bitwarden",
    "Windows",
    "Linux",
    "Lua",
    "Python",
    "Docker",
    "TLS",
    "URL",
    "UTC",
    "API",
    "HTTP",
    "HTTPS",
    "RPC",
    "JSON",
    "TOML",
    "OSC",
    "PEM",
    "PuTTY",
    "SecureCRT",
    "MobaXterm",
    "PowerShell",
    "View",
    "RD",
    "PIN",
    "Gateway",
    "X11",
    "ID",
    "IP",
    "DNS",
    "CPU",
    "RAM",
    "OK",
    "GitHub",
    "GitLab",
];

/// Constants whose text is deliberately in capitals: a security alert that must stand out.
const LABEL_ALLOWED_SHOUTING: &[&str] = &["HOSTKEY_CHANGED_TITLE"];

/// Whether a constant holds a short label (a menu entry, button, title, tab or section name)
/// rather than a sentence.
fn is_label_constant(name: &str) -> bool {
    ["LABEL", "BUTTON", "SECTION", "MENU", "TAB_", "TITLE"]
        .iter()
        .any(|part| name.contains(part))
}

/// The constants of one strings source whose text is a label in Title Case.
fn title_case_labels(source: &str) -> Vec<(String, String)> {
    let mut found = Vec::new();
    for line in source.lines() {
        let Some(rest) = line.trim_start().strip_prefix("pub const ") else {
            continue;
        };
        let Some((name, value)) = rest.split_once(": &str = \"") else {
            continue;
        };
        let Some(text) = value.strip_suffix("\";") else {
            continue;
        };
        if LABEL_ALLOWED_SHOUTING.contains(&name) {
            continue;
        }
        if !is_label_constant(name) || text.contains(['.', ':', ',', '{', '(']) {
            continue;
        }
        let words: Vec<&str> = text.split(' ').collect();
        let shouting = words.iter().skip(1).any(|word| {
            word.starts_with(|c: char| c.is_uppercase()) && !LABEL_CAPITALISED_WORDS.contains(word)
        });
        if words.len() >= 2 && shouting {
            found.push((name.to_owned(), text.to_owned()));
        }
    }
    found
}

#[test]
fn labels_are_in_sentence_case() {
    let mut offenders = Vec::new();
    for file in GuiSources::strings().iter().filter(|file| !file.is_tests()) {
        for (name, text) in title_case_labels(&file.text) {
            offenders.push(format!("{file}: {name} = {text:?}"));
        }
    }
    assert!(
        offenders.is_empty(),
        "labels use sentence case (only the first word and proper nouns or acronyms are \
         capitalised); fix the text or add the word to LABEL_CAPITALISED_WORDS: {offenders:#?}"
    );
}

#[test]
fn the_sentence_case_scan_flags_a_title_case_label_only() {
    let flagged = |line: &str| !title_case_labels(line).is_empty();
    assert!(flagged(r#"pub const BUTTON_RUN_ALL: &str = "Run All";"#));
    assert!(flagged(
        r#"pub const MENU_OPEN_THE_Thing: &str = "Open The Thing";"#
    ));
    assert!(!flagged(r#"pub const BUTTON_RUN_ALL: &str = "Run all";"#));
    assert!(!flagged(
        r#"pub const BUTTON_CLOSE: &str = "Close Transitus";"#
    ));
    assert!(!flagged(r#"pub const NOTE_RUN: &str = "Run All";"#));
}
