//! Every button of the app takes keyboard focus and carries a theme style: sources use
//! `key_button` (or `ButtonKind` and `named_icon`, which build on it), never iced's mouse-only
//! `button`. A file that brings the `button` constructor in scope must be in [`ALLOWED`], with
//! the reason it may.

use super::{GuiSources, SourceFile};

/// Files that may use iced's own `button`, and why.
const ALLOWED: [(&str, &str); 7] = [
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
        "panels/session_tree.rs",
        "the folder marker of a row is pointer-only so a folder adds no Tab stop; Left and \
         Right collapse and expand it in the tree",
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

/// Whether `source` brings iced's `button` constructor in scope or calls it by path.
fn uses_plain_button(source: &str) -> bool {
    let code = SourceFile::without_test_modules(source);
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

#[test]
fn only_the_allowed_files_use_the_mouse_only_button() {
    // The rules' own samples name the constructor.
    let mut using: Vec<String> = GuiSources::files()
        .into_iter()
        .filter(|file| !file.path.starts_with("source_rules/") && uses_plain_button(&file.text))
        .map(|file| file.path)
        .collect();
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

/// Production code of a source file with comments, literal contents and test modules removed.
struct ProductionSource(String);

impl ProductionSource {
    fn new(source: &str) -> Self {
        // A `mod tests;` declaration goes first: it has no block for the loop below to remove.
        let source = SourceFile::without_test_modules(source);
        let mut text = Self::without_comments_and_literals(&source);
        while let Some(start) = text.find("#[cfg(test)]") {
            let end = Self::block_end(&text, start).unwrap_or(text.len());
            text.replace_range(start..end, "");
        }
        Self(text)
    }

    fn without_comments_and_literals(source: &str) -> String {
        let chars: Vec<char> = source.chars().collect();
        let mut out = String::new();
        let mut i = 0;
        while i < chars.len() {
            match chars[i] {
                '/' if chars.get(i + 1) == Some(&'/') => {
                    while i < chars.len() && chars[i] != '\n' {
                        i += 1;
                    }
                }
                '"' => {
                    i += 1;
                    while i < chars.len() && chars[i] != '"' {
                        i += if chars[i] == '\\' { 2 } else { 1 };
                    }
                    i += 1;
                    out.push_str("\"\"");
                }
                '\'' if chars.get(i + 1) == Some(&'\\') => {
                    i += 2;
                    while i < chars.len() && chars[i] != '\'' {
                        i += 1;
                    }
                    i += 1;
                }
                '\'' if chars.get(i + 2) == Some(&'\'') => i += 3,
                c => {
                    out.push(c);
                    i += 1;
                }
            }
        }
        out
    }

    /// The offset just past the first balanced `{..}` block at or after `from`.
    fn block_end(text: &str, from: usize) -> Option<usize> {
        let mut depth = 0usize;
        for (offset, c) in text[from..].char_indices() {
            match c {
                '{' => depth += 1,
                '}' => {
                    depth = depth.checked_sub(1)?;
                    if depth == 0 {
                        return Some(from + offset + 1);
                    }
                }
                _ => {}
            }
        }
        None
    }

    /// The offset just past the balanced `(..)` group that starts at `open`.
    fn group_end(text: &str, open: usize) -> Option<usize> {
        let mut depth = 0usize;
        for (offset, c) in text[open..].char_indices() {
            match c {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        return Some(open + offset + 1);
                    }
                }
                _ => {}
            }
        }
        None
    }

    /// The names of the methods chained onto the call that ends at `end`.
    fn chain_after(&self, mut end: usize) -> Vec<&str> {
        let text = &self.0;
        let mut methods = Vec::new();
        loop {
            let rest = text[end..].trim_start();
            let Some(call) = rest.strip_prefix('.') else {
                return methods;
            };
            let call_start = text.len() - call.len();
            let name_len = call
                .find(|c: char| !(c.is_alphanumeric() || c == '_'))
                .unwrap_or(call.len());
            let after_name = call_start + name_len;
            // A turbofish or a field access ends the chain of plain calls.
            if !text[after_name..].starts_with('(') {
                return methods;
            }
            methods.push(&text[call_start..after_name]);
            let Some(next) = Self::group_end(text, after_name) else {
                return methods;
            };
            end = next;
        }
    }

    /// The line of every `key_button(` call that is not given a style in its builder chain.
    fn unstyled_buttons(&self) -> Vec<usize> {
        let mut lines = Vec::new();
        for (at, _) in self.0.match_indices("key_button(") {
            let open = at + "key_button".len();
            let styled = Self::group_end(&self.0, open)
                .is_some_and(|end| self.chain_after(end).contains(&"style"));
            if !styled {
                lines.push(self.0[..at].matches('\n').count() + 1);
            }
        }
        lines
    }
}

struct ThemedButtonGuard;

impl ThemedButtonGuard {
    /// Files whose `key_button(` calls need no `.style(`, and why.
    const ALLOWED: [(&'static str, &'static str); 1] = [(
        "widgets/color_picker/tests.rs",
        "test module whose buttons are invisible hit targets over a stack",
    )];

    /// Every unstyled `key_button(` call of the files under `src` that are not allowed, as
    /// `file (line N of the production code)`.
    fn unthemed() -> Vec<String> {
        let mut found = Vec::new();
        for file in GuiSources::files() {
            if Self::ALLOWED
                .iter()
                .any(|(allowed, _)| *allowed == file.path)
                || file.is_tests()
            {
                continue;
            }
            for line in ProductionSource::new(&file.text).unstyled_buttons() {
                found.push(format!("{file} (line {line} of the production code)"));
            }
        }
        found
    }
}

#[test]
fn every_button_of_the_app_carries_a_theme_style_unless_its_file_is_allowed() {
    assert_eq!(ThemedButtonGuard::unthemed(), Vec::<String>::new());
}

#[test]
fn every_allowed_file_still_has_an_unstyled_button() {
    let files = GuiSources::files();
    for (name, reason) in ThemedButtonGuard::ALLOWED {
        let file = files
            .iter()
            .find(|file| file.path == name)
            .unwrap_or_else(|| panic!("{name} ({reason}) no longer exists"));
        assert!(
            !ProductionSource::new(&file.text)
                .unstyled_buttons()
                .is_empty(),
            "{name} no longer needs its allow list entry"
        );
    }
}

#[test]
fn the_guard_flags_a_bare_button_and_ignores_comments_strings_and_test_modules() {
    let source = r#"
        // key_button(text("a"))
        const NOTE: &str = "key_button(text(\"b\"))";
        fn view() {
            let bare = key_button(text("c")).width(1).on_press(());
            let styled = key_button(text("d"))
                .width(1)
                .style(move |t, s| themed(t, s))
                .on_press(());
        }
        #[cfg(test)]
        mod tests {
            fn t() { key_button(text("e")); }
        }
    "#;

    assert_eq!(ProductionSource::new(source).unstyled_buttons(), [5]);
}

#[test]
fn a_style_after_the_statement_ends_does_not_count() {
    let source = "fn a() { let b = key_button(text(\"x\")); other().style(1); }";

    assert_eq!(ProductionSource::new(source).unstyled_buttons().len(), 1);
}
