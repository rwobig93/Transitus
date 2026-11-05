//! Guards the rule that every interactive button takes keyboard focus: sources use
//! `key_button` (or `ButtonKind` and `named_icon`, which build on it), never iced's mouse-only
//! `button`. A file that brings the `button` constructor in scope must be in [`ALLOWED`], with
//! the reason it may.

use std::fs;
use std::path::{Path, PathBuf};

/// Files that may use iced's own `button`, and why.
const ALLOWED: [(&str, &str); 6] = [
    (
        "contrast.rs",
        "reads the colors of button styles; no button is built",
    ),
    (
        "style.rs",
        "style functions typed over `button::Status`; no button is built",
    ),
    (
        "widgets/ui/button.rs",
        "style function types over `button::Status`; the buttons it builds are key buttons",
    ),
    (
        "dialogs/theme_editor/view.rs",
        "non-interactive samples of the styles being edited",
    ),
    (
        "widgets/action_bar.rs",
        "the remote action bar is pointer-only so no focus competes with the remote keyboard; \
         its chords are also in the tab menu",
    ),
    (
        "widgets/terminal/clipboard.rs",
        "terminal prompt buttons are answered by Esc and Ctrl+Shift+Enter, and are kept out of \
         Tab traversal because Tab then Enter is typing in a shell",
    ),
];

/// The source before its first test module.
fn production_code(source: &str) -> &str {
    source
        .find("#[cfg(test)]")
        .map_or(source, |end| &source[..end])
}

/// Whether `source` brings iced's `button` constructor in scope or calls it by path.
fn uses_plain_button(source: &str) -> bool {
    let code = production_code(source);
    if code.contains(concat!("widget::", "button", "(")) {
        return true;
    }
    code.match_indices("use iced::widget::").any(|(at, found)| {
        let rest = &code[at + found.len()..];
        let statement = rest.split(';').next().unwrap_or_default().trim();
        let items = match statement.strip_prefix('{') {
            Some(list) => list.trim_end_matches('}'),
            None => statement,
        };
        // `button::Status` and the like are types; only the bare name is the constructor.
        items.split(',').any(|item| item.trim() == "button")
    })
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).expect("read src dir") {
        let path = entry.expect("dir entry").path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
}

#[test]
fn only_the_allowed_files_use_the_mouse_only_button() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    rust_files(&src, &mut files);
    let mut using = Vec::new();
    for file in files {
        let source = fs::read_to_string(&file).expect("readable source");
        if uses_plain_button(&source) {
            let relative = file.strip_prefix(&src).expect("under src");
            using.push(
                relative
                    .to_string_lossy()
                    .replace(std::path::MAIN_SEPARATOR, "/"),
            );
        }
    }
    using.sort();
    let mut allowed: Vec<_> = ALLOWED.iter().map(|(file, _)| (*file).to_owned()).collect();
    allowed.sort();
    assert_eq!(
        using, allowed,
        "a file uses iced's `button`: use `key_button` or `ButtonKind` so it takes keyboard \
         focus, or list the file in ALLOWED with the reason (a stale entry fails too)"
    );
}

#[test]
fn the_scan_sees_every_way_of_bringing_the_constructor_in_scope() {
    for source in [
        "use iced::widget::button;",
        "use iced::widget::{column, button, text};",
        "use iced::widget::{\n    column,\n    button,\n};",
        "let b = iced::widget::button(text(\"x\"));",
    ] {
        assert!(uses_plain_button(source), "{source}");
    }
}

#[test]
fn the_scan_ignores_types_key_buttons_and_tests() {
    for source in [
        "use iced::widget::button::{Status, Style};",
        "use iced::widget::{column, button::Status};",
        "use crate::widgets::key_button::key_button;",
        "let b = key_button(text(\"x\"));",
        "fn f() {}\n#[cfg(test)]\nmod tests {\n    use iced::widget::button;\n}",
    ] {
        assert!(!uses_plain_button(source), "{source}");
    }
}
