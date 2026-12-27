//! Guards the layering of the crate: the UI layer (the widgets, the modal kit, the chords, the
//! theme and their helpers) names no feature of the app, so features can depend on it and never
//! the other way round.

use std::fs;
use std::path::{Path, PathBuf};

/// The modules the UI layer may name.
const UI_MODULES: [&str; 12] = [
    "widgets",
    "modal",
    "chords",
    "theme",
    "style",
    "contrast",
    "os_contrast",
    "os_portal",
    "os_motion",
    "render_health",
    "window_scope",
    "strings",
];

/// Widgets that are views of one feature and stay with it, and why.
const EXEMPT: [(&str, &str); 5] = [
    ("widgets/action_bar.rs", "sends the workspace's messages"),
    (
        "widgets/algorithm_checklist.rs",
        "the SSH algorithm lists of the profile and session editors",
    ),
    (
        "widgets/connect_bar.rs",
        "reads the session tree and the panel layout",
    ),
    (
        "widgets/failure_panel.rs",
        "points at settings rows and reads the session status bar",
    ),
    ("widgets/pane_keys.rs", "names the file browser's sides"),
];

/// Every path written after a `name::` in `source`, with `use` groups spelled out: the source
/// `name::{a, b::{c, d}}` gives `[a]`, `[b, c]` and `[b, d]`.
fn paths_after(source: &str, name: &str) -> Vec<Vec<String>> {
    let prefix = format!("{name}::");
    let mut paths = Vec::new();
    for (at, _) in source.match_indices(&prefix) {
        // `mycrate::` is not `crate::`.
        if !source[..at].ends_with(is_identifier) {
            tree(&mut &source[at + prefix.len()..], &[], &mut paths);
        }
    }
    paths
}

fn is_identifier(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// Reads one path or group from the front of `rest`.
fn tree(rest: &mut &str, above: &[String], paths: &mut Vec<Vec<String>>) {
    *rest = rest.trim_start();
    if let Some(group) = rest.strip_prefix('{') {
        *rest = group;
        loop {
            *rest = rest.trim_start_matches(|c: char| c.is_whitespace() || c == ',');
            if let Some(after) = rest.strip_prefix('}') {
                *rest = after;
                return;
            }
            let before = rest.len();
            tree(rest, above, paths);
            if rest.len() == before {
                return;
            }
        }
    }
    let end = rest
        .find(|c| !is_identifier(c) && c != '*')
        .unwrap_or(rest.len());
    if end == 0 {
        return;
    }
    let mut path = above.to_vec();
    path.push(rest[..end].to_owned());
    *rest = &rest[end..];
    if let Some(deeper) = rest.strip_prefix("::") {
        *rest = deeper;
        tree(rest, &path, paths);
        return;
    }
    if let Some(alias) = rest.trim_start().strip_prefix("as ") {
        *rest = alias.trim_start_matches(is_identifier);
    }
    paths.push(path);
}

/// The source before its first test module, without its comment lines.
fn production_code(source: &str) -> String {
    let end = source
        .find("\n#[cfg(test)]\nmod tests")
        .unwrap_or(source.len());
    source[..end]
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// What `source` names that the UI layer may not: modules of the crate outside [`UI_MODULES`]
/// and strings that are not among `ui_strings`.
fn violations(source: &str, ui_strings: &[&str]) -> Vec<String> {
    let code = production_code(source);
    let mut found = Vec::new();
    for path in paths_after(&code, "crate") {
        if !UI_MODULES.contains(&path[0].as_str()) {
            found.push(format!("crate::{}", path.join("::")));
        }
    }
    let strings = paths_after(&code, "strings");
    for path in strings {
        if !ui_strings.contains(&path[0].as_str()) {
            found.push(format!("strings::{}", path[0]));
        }
    }
    found.sort();
    found.dedup();
    found
}

/// The names `strings/ui.rs` defines.
fn defined_strings(source: &str) -> Vec<&str> {
    source
        .lines()
        .filter_map(|line| {
            let item = line
                .strip_prefix("pub const fn ")
                .or_else(|| line.strip_prefix("pub const "))
                .or_else(|| line.strip_prefix("pub fn "))?;
            item.split(|c| !is_identifier(c)).next()
        })
        .collect()
}

/// Whether the file at `path`, below `src`, is production code of the UI layer.
fn is_ui_layer(path: &str) -> bool {
    let test_code = path.ends_with("tests.rs")
        || path == "widgets/boundary.rs"
        || path.contains("/tests/")
        || path.starts_with("widgets/test_support/");
    let folder = [
        "widgets/",
        "modal/",
        "chords/",
        "os_contrast/",
        "os_motion/",
    ];
    let file = [
        "theme.rs",
        "style.rs",
        "contrast.rs",
        "os_contrast.rs",
        "os_portal.rs",
        "os_motion.rs",
        "render_health.rs",
        "window_scope.rs",
        "strings/ui.rs",
    ];
    !test_code && (folder.iter().any(|f| path.starts_with(f)) || file.contains(&path))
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
fn the_ui_layer_names_no_feature() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let strings = fs::read_to_string(src.join("strings/ui.rs")).expect("strings/ui.rs");
    let ui_strings = defined_strings(&strings);
    let mut files = Vec::new();
    rust_files(&src, &mut files);
    let mut scanned = 0;
    let mut naming = Vec::new();
    let mut exempt = Vec::new();
    for file in files {
        let relative = file
            .strip_prefix(&src)
            .expect("under src")
            .to_string_lossy()
            .replace(std::path::MAIN_SEPARATOR, "/");
        if !is_ui_layer(&relative) {
            continue;
        }
        scanned += 1;
        let source = fs::read_to_string(&file).expect("readable source");
        let found = violations(&source, &ui_strings);
        if found.is_empty() {
            continue;
        }
        if EXEMPT.iter().any(|(name, _)| *name == relative) {
            exempt.push(relative);
        } else {
            naming.push(format!("{relative}: {}", found.join(", ")));
        }
    }
    assert!(scanned > 50, "only {scanned} files of the UI layer found");
    naming.sort();
    assert!(
        naming.is_empty(),
        "the UI layer names a feature. Take the value as a parameter, or move the code to the \
         feature; a string of a shared widget goes in strings/ui.rs:\n{}",
        naming.join("\n")
    );
    exempt.sort();
    let expected: Vec<_> = EXEMPT.iter().map(|(name, _)| (*name).to_owned()).collect();
    assert_eq!(
        exempt, expected,
        "an exempt file names no feature any more: take it off EXEMPT"
    );
}

#[test]
fn the_boundary_scan_sees_grouped_and_nested_paths() {
    let ui_strings = ["OK", "count"];
    for (source, expected) in [
        ("use crate::panels::Slot;", vec!["crate::panels::Slot"]),
        (
            "use crate::{style, app::Message, widgets::icon};",
            vec!["crate::app::Message"],
        ),
        (
            "use crate::{\n    strings,\n    session::{status_bar::{self, BarAction}, spec},\n};",
            vec![
                "crate::session::spec",
                "crate::session::status_bar::BarAction",
                "crate::session::status_bar::self",
            ],
        ),
        (
            "let x = crate::workspace::Action::NewTab;",
            vec!["crate::workspace::Action::NewTab"],
        ),
        ("use crate::dialogs as kit;", vec!["crate::dialogs"]),
        ("text(strings::OTHER)", vec!["strings::OTHER"]),
        ("use crate::strings::{OK, other};", vec!["strings::other"]),
        (
            "use crate::{strings::{self, count}, theme};",
            vec!["strings::self"],
        ),
    ] {
        assert_eq!(violations(source, &ui_strings), expected, "{source}");
    }
    for source in [
        "use crate::{strings, theme};\nfn f() { strings::OK; strings::count(1); }",
        "//! [`crate::workspace::Tab`]\n    /// strings::OTHER",
        "use mycrate::app;",
        "fn f() {}\n#[cfg(test)]\nmod tests {\n    use crate::app;\n}",
    ] {
        assert_eq!(violations(source, &ui_strings), [""; 0], "{source}");
    }
    assert_eq!(
        defined_strings("pub const A: &str = \"\";\npub fn b() {}\npub const fn c() {}\nfn d() {}"),
        ["A", "b", "c"]
    );
}
