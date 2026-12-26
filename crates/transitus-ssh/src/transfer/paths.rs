//! Path handling for transfers. Remote paths and names are untrusted input: a hostile or
//! compromised server chooses every name in a directory listing, so nothing from a listing may
//! reach a local path without passing [`sanitize_component`] (one name) or [`join_under`] (a
//! relative path below a root).
//!
//! The rules are the strictest of Windows and Unix and apply on every platform, so a tree
//! downloaded on Linux is also safe to copy to Windows, and the behavior is the same
//! everywhere:
//!
//! - rejected: empty names, `.` and `..` (also with trailing dots or spaces, which Windows
//!   strips), path separators (`/` and `\`), absolute paths, drive letters (`C:`, `C:x`),
//!   reserved device names (`CON`, `NUL`, `COM1`, ... with or without an extension) and names
//!   longer than [`MAX_NAME_BYTES`];
//! - replaced by `_`: control characters, `<>:"|?*`, and a trailing dot or space.
//!
//! Remote paths are POSIX paths (`/` separators); the `remote_*` helpers work on them as text.

use std::path::{Component, Path, PathBuf};

/// Longest accepted name, in bytes (`NAME_MAX` on common filesystems).
pub const MAX_NAME_BYTES: usize = 255;
/// Deepest accepted relative path, in components.
pub const MAX_COMPONENTS: usize = 64;
/// Suffix of the temporary file a transfer writes before renaming it into place.
pub const PART_SUFFIX: &str = ".transitus-part";

/// Why a remote name or path was refused.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PathError {
    #[error("the name is empty")]
    Empty,
    /// `.`, `..` or a name that Windows would reduce to one of them (`.. `, `...`).
    #[error("`{0}` refers to a directory, not a file name")]
    Traversal(String),
    #[error("`{0}` contains a path separator")]
    Separator(String),
    #[error("`{0}` is an absolute path")]
    Absolute(String),
    #[error("`{0}` starts with a drive letter")]
    DriveLetter(String),
    #[error("`{0}` is a reserved device name")]
    Reserved(String),
    #[error("the name is longer than {MAX_NAME_BYTES} bytes")]
    TooLong,
    #[error("the path has more than {MAX_COMPONENTS} components")]
    TooDeep,
}

/// The Unicode bidirectional embeddings, overrides and isolates (U+202A to U+202E, U+2066 to
/// U+2069), which can reorder how the text around them is shown: a right-to-left override
/// before `cod.exe` displays it as `exe.doc`. Shared by every cleaner of server text.
pub fn is_bidi_control(c: char) -> bool {
    matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

/// Control characters and the bidirectional controls ([`is_bidi_control`]).
fn is_unsafe_char(c: char) -> bool {
    c.is_control() || is_bidi_control(c)
}

/// Makes `text` safe to show: control characters (which could move the cursor or forge lines
/// in a terminal-like widget) become `?`. Use it on every server-supplied string shown in the UI.
pub fn display_safe(text: &str) -> String {
    text.chars()
        .map(|c| if is_unsafe_char(c) { '?' } else { c })
        .collect()
}

/// Validates and sanitizes one remote file or directory name for use as a local name; see the
/// module docs for the rules.
pub fn sanitize_component(name: &str) -> Result<String, PathError> {
    if name.is_empty() {
        return Err(PathError::Empty);
    }
    if name.contains(['/', '\\']) {
        return Err(PathError::Separator(display_safe(name)));
    }
    if name.trim_end_matches(['.', ' ']).is_empty() {
        return Err(PathError::Traversal(display_safe(name)));
    }
    let mut chars = name.chars();
    if let (Some(first), Some(':')) = (chars.next(), chars.next())
        && first.is_ascii_alphabetic()
    {
        return Err(PathError::DriveLetter(display_safe(name)));
    }
    if is_reserved_device_name(name) {
        return Err(PathError::Reserved(display_safe(name)));
    }

    let mut clean: String = name
        .chars()
        .map(|c| {
            if is_unsafe_char(c) || matches!(c, '<' | '>' | ':' | '"' | '|' | '?' | '*') {
                '_'
            } else {
                c
            }
        })
        .collect();
    // Windows drops trailing dots and spaces, so "a." and "a" would be the same file.
    let trimmed = clean.trim_end_matches(['.', ' ']).len();
    let dropped = clean.len() - trimmed;
    clean.truncate(trimmed);
    clean.extend(std::iter::repeat_n('_', dropped));

    if clean.len() > MAX_NAME_BYTES {
        return Err(PathError::TooLong);
    }
    // Belt and braces: whatever the rules above missed, the platform must agree this is a
    // single plain name.
    if !matches!(
        Path::new(&clean)
            .components()
            .collect::<Vec<_>>()
            .as_slice(),
        [Component::Normal(_)]
    ) {
        return Err(PathError::Separator(display_safe(name)));
    }
    Ok(clean)
}

/// Windows device names, matched on the part before the first dot, ignoring case and trailing
/// spaces (`nul.txt` and `NUL ` are the device too).
fn is_reserved_device_name(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or_default().trim_end();
    let upper = stem.to_uppercase();
    if matches!(
        upper.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) {
        return true;
    }
    for prefix in ["COM", "LPT"] {
        if let Some(rest) = upper.strip_prefix(prefix) {
            let mut rest = rest.chars();
            if let (Some(digit), None) = (rest.next(), rest.next())
                && (digit.is_ascii_digit() || matches!(digit, '\u{b9}' | '\u{b2}' | '\u{b3}'))
            {
                return true;
            }
        }
    }
    false
}

/// Validates a relative remote path (`a/b/c`) component by component and returns it as a local
/// relative path made only of plain names.
pub fn safe_relative_path(remote_relative: &str) -> Result<PathBuf, PathError> {
    if remote_relative.starts_with('/') {
        return Err(PathError::Absolute(display_safe(remote_relative)));
    }
    let mut out = PathBuf::new();
    let mut count = 0usize;
    for part in remote_relative.split('/') {
        count += 1;
        if count > MAX_COMPONENTS {
            return Err(PathError::TooDeep);
        }
        out.push(sanitize_component(part)?);
    }
    Ok(out)
}

/// `root` joined with the validated relative remote path. The result is always below `root`.
pub fn join_under(root: &Path, remote_relative: &str) -> Result<PathBuf, PathError> {
    Ok(root.join(safe_relative_path(remote_relative)?))
}

/// Joins a remote directory and a name with exactly one `/`.
pub fn remote_join(dir: &str, name: &str) -> String {
    if dir.is_empty() {
        name.to_owned()
    } else if dir.ends_with('/') {
        format!("{dir}{name}")
    } else {
        format!("{dir}/{name}")
    }
}

/// The last component of a remote path, `None` for the root or an empty path.
pub fn remote_file_name(path: &str) -> Option<&str> {
    let trimmed = path.trim_end_matches('/');
    let name = trimmed.rsplit('/').next().unwrap_or(trimmed);
    (!name.is_empty()).then_some(name)
}

/// The directory part of a remote path: `/a/b` gives `/a`, `/a` gives `/`, and the root (or an
/// empty path) has none. A relative path with one component has none either.
pub fn remote_parent(path: &str) -> Option<String> {
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() {
        return None;
    }
    match trimmed.rfind('/') {
        Some(0) => Some("/".to_owned()),
        Some(index) => Some(trimmed[..index].to_owned()),
        None => None,
    }
}

/// `<name>.<tag>` and [`PART_SUFFIX`], with `name` cut so the whole stays within
/// [`MAX_NAME_BYTES`].
fn part_name(name: &str, tag: &str) -> String {
    let room = MAX_NAME_BYTES.saturating_sub(1 + tag.len() + PART_SUFFIX.len());
    format!(
        "{}.{tag}{PART_SUFFIX}",
        &name[..name.floor_char_boundary(room)]
    )
}

/// The temporary sibling the transfer with this `tag` writes to before renaming it over `path`.
pub fn part_path(path: &Path, tag: &str) -> PathBuf {
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    path.with_file_name(part_name(&name, tag))
}

/// [`part_path`] for a remote path.
pub fn remote_part_path(path: &str, tag: &str) -> String {
    let path = path.trim_end_matches('/');
    let (dir, name) = path.split_at(path.rfind('/').map_or(0, |slash| slash + 1));
    format!("{dir}{}", part_name(name, tag))
}

/// Refuses a local transfer target that is not a plain path to a file: a `..` component (however
/// the path was built) or no file name at all. The target itself may be absolute; the user picks
/// where files go, the server only picks names below it.
pub fn check_local_target(path: &Path) -> Result<(), PathError> {
    if path
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(PathError::Traversal(display_safe(&path.to_string_lossy())));
    }
    if path.file_name().is_none() {
        return Err(PathError::Empty);
    }
    Ok(())
}

/// `name` with `(n)` before its last extension: `a.txt` gives `a (2).txt` and `archive.tar.gz`
/// gives `archive.tar (2).gz`. A name with no extension, or only a leading dot, gets the number
/// at the end (`.bashrc (2)`).
pub fn numbered_name(name: &str, n: u32) -> String {
    match name.rfind('.') {
        Some(dot) if dot > 0 && dot + 1 < name.len() => {
            format!("{} ({n}){}", &name[..dot], &name[dot..])
        }
        _ => format!("{name} ({n})"),
    }
}

/// `1.5 MiB` style size for the UI.
pub fn format_size(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    #[allow(
        clippy::cast_precision_loss,
        reason = "a size shown with one decimal needs no exact value"
    )]
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    format!("{value:.1} {}", UNITS[unit])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_numbered_name_puts_the_number_before_the_last_extension() {
        for (name, n, want) in [
            ("a.txt", 2, "a (2).txt"),
            ("a.txt", 3, "a (3).txt"),
            ("archive.tar.gz", 2, "archive.tar (2).gz"),
            (".bashrc", 2, ".bashrc (2)"),
            ("README", 2, "README (2)"),
            ("trailing.", 2, "trailing. (2)"),
            ("dir.d", 12, "dir (12).d"),
        ] {
            assert_eq!(numbered_name(name, n), want, "{name}");
        }
    }

    #[test]
    fn plain_names_pass_unchanged() {
        for name in [
            "report.txt",
            "a b",
            ".bashrc",
            "naïve.md",
            "x.tar.gz",
            "..a",
            "a..b",
        ] {
            assert_eq!(sanitize_component(name).as_deref(), Ok(name), "{name}");
        }
    }

    #[test]
    fn traversal_names_are_rejected_including_windows_spellings() {
        for name in [".", "..", "...", ".. ", ". .", " ", "  "] {
            assert!(
                matches!(sanitize_component(name), Err(PathError::Traversal(_))),
                "{name:?}"
            );
        }
    }

    #[test]
    fn separators_and_absolute_paths_are_rejected() {
        for name in [
            "a/b",
            "../x",
            "a\\b",
            "..\\..\\x",
            "/etc/passwd",
            "\\\\host\\share",
            "Z:\\x",
        ] {
            assert!(
                matches!(sanitize_component(name), Err(PathError::Separator(_))),
                "{name:?}"
            );
        }
        assert!(matches!(
            safe_relative_path("/etc/passwd"),
            Err(PathError::Absolute(_))
        ));
        assert_eq!(sanitize_component(""), Err(PathError::Empty));
    }

    #[test]
    fn drive_letters_are_rejected() {
        for name in ["C:", "c:evil", "D:file.txt"] {
            assert!(
                matches!(sanitize_component(name), Err(PathError::DriveLetter(_))),
                "{name:?}"
            );
        }
        // A colon later in the name is only replaced.
        assert_eq!(sanitize_component("ab:c").as_deref(), Ok("ab_c"));
        assert_eq!(sanitize_component("1:2").as_deref(), Ok("1_2"));
    }

    #[test]
    fn reserved_device_names_are_rejected_in_every_spelling() {
        for name in [
            "CON",
            "con",
            "Prn",
            "AUX",
            "NUL",
            "nul.txt",
            "NUL.tar.gz",
            "COM1",
            "com9",
            "LPT1.log",
            "COM0",
            "LPT\u{b2}",
            "CONIN$",
            "CONOUT$",
            "NUL ",
        ] {
            assert!(
                matches!(sanitize_component(name), Err(PathError::Reserved(_))),
                "{name:?}"
            );
        }
        for name in ["console", "COM10", "COMX", "LPT", "nullable", "auxiliary"] {
            assert!(sanitize_component(name).is_ok(), "{name:?}");
        }
    }

    #[test]
    fn unsafe_characters_are_replaced_not_kept() {
        assert_eq!(sanitize_component("a<b>c").as_deref(), Ok("a_b_c"));
        assert_eq!(sanitize_component("q?*|\"").as_deref(), Ok("q____"));
        assert_eq!(
            sanitize_component("new\nline\u{1b}[2J").as_deref(),
            Ok("new_line_[2J")
        );
        assert_eq!(sanitize_component("trailing.").as_deref(), Ok("trailing_"));
        assert_eq!(
            sanitize_component("trailing. .").as_deref(),
            Ok("trailing___")
        );
        assert_eq!(sanitize_component("a\u{202e}b").as_deref(), Ok("a_b"));
    }

    #[test]
    fn over_long_names_are_rejected() {
        let long = "a".repeat(MAX_NAME_BYTES + 1);
        assert_eq!(sanitize_component(&long), Err(PathError::TooLong));
        assert!(sanitize_component(&"a".repeat(MAX_NAME_BYTES)).is_ok());
    }

    #[test]
    fn relative_paths_stay_below_the_root() {
        let root = Path::new("dl");
        assert_eq!(
            join_under(root, "a/b/c.txt").unwrap(),
            root.join("a").join("b").join("c.txt")
        );
        for bad in [
            "../x",
            "a/../../x",
            "a//b",
            "a/./b",
            "a/",
            "C:/x",
            "a/CON/b",
            "",
        ] {
            assert!(join_under(root, bad).is_err(), "{bad:?}");
        }
        let deep = vec!["d"; MAX_COMPONENTS + 1].join("/");
        assert_eq!(safe_relative_path(&deep), Err(PathError::TooDeep));
    }

    #[test]
    fn a_joined_path_never_escapes_the_root() {
        let root = Path::new("dl");
        let names = [
            "ok",
            "a",
            "..",
            "a/..",
            "..\\x",
            "C:",
            "~",
            "$HOME",
            "%TEMP%",
            "\u{202e}txt.exe",
        ];
        for a in names {
            for b in names {
                if let Ok(path) = join_under(root, &format!("{a}/{b}")) {
                    assert!(path.starts_with(root));
                    assert!(
                        path.components()
                            .skip(1)
                            .all(|c| matches!(c, Component::Normal(_))),
                        "{path:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn remote_path_helpers_follow_posix_rules() {
        assert_eq!(remote_join("/a", "b"), "/a/b");
        assert_eq!(remote_join("/a/", "b"), "/a/b");
        assert_eq!(remote_join("/", "b"), "/b");
        assert_eq!(remote_join("", "b"), "b");
        assert_eq!(remote_file_name("/a/b.txt"), Some("b.txt"));
        assert_eq!(remote_file_name("/a/b/"), Some("b"));
        assert_eq!(remote_file_name("/"), None);
        assert_eq!(remote_parent("/a/b"), Some("/a".to_owned()));
        assert_eq!(remote_parent("/a"), Some("/".to_owned()));
        assert_eq!(remote_parent("/"), None);
        assert_eq!(remote_parent("a"), None);
    }

    #[test]
    fn part_paths_are_siblings_with_the_tag_in_the_name() {
        assert_eq!(
            part_path(Path::new("dl/file.bin"), "0a1b2c3d"),
            PathBuf::from("dl/file.bin.0a1b2c3d.transitus-part")
        );
        assert_eq!(
            remote_part_path("/a/b", "0a1b2c3d"),
            "/a/b.0a1b2c3d.transitus-part"
        );
        assert_eq!(
            remote_part_path("b", "0a1b2c3d"),
            "b.0a1b2c3d.transitus-part"
        );
    }

    #[test]
    fn a_long_name_keeps_the_part_within_255_bytes() {
        // Three bytes each, so the cut falls inside a character.
        for name in ["n".repeat(MAX_NAME_BYTES), "\u{20ac}".repeat(85)] {
            let local = part_path(&Path::new("dl").join(&name), "0a1b2c3d");
            let part = local.file_name().unwrap().to_str().unwrap();
            assert!(part.len() <= MAX_NAME_BYTES, "{}", part.len());
            assert!(part.len() > MAX_NAME_BYTES - 3, "{}", part.len());
            assert!(part.ends_with(".0a1b2c3d.transitus-part"), "{part}");
            assert_eq!(
                remote_part_path(&format!("/srv/{name}"), "0a1b2c3d"),
                format!("/srv/{part}")
            );
        }
    }

    #[test]
    fn local_targets_with_parent_components_are_refused() {
        assert!(check_local_target(Path::new("dl/file")).is_ok());
        assert!(matches!(
            check_local_target(Path::new("dl/../file")),
            Err(PathError::Traversal(_))
        ));
        assert!(check_local_target(Path::new("..")).is_err());
        assert_eq!(check_local_target(Path::new("/")), Err(PathError::Empty));
    }

    #[test]
    fn control_characters_never_reach_the_display() {
        assert_eq!(display_safe("a\u{1b}[31mb\r\nc"), "a?[31mb??c");
        let err = sanitize_component("..\u{1b}[2K/").unwrap_err().to_string();
        assert!(!err.chars().any(char::is_control), "{err:?}");
    }

    #[test]
    fn sizes_are_formatted_for_people() {
        assert_eq!(format_size(0), "0 B");
        assert_eq!(format_size(1023), "1023 B");
        assert_eq!(format_size(1536), "1.5 KiB");
        assert_eq!(format_size(5 * 1024 * 1024), "5.0 MiB");
    }
}
