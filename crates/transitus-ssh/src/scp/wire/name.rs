//! Names on the wire and text shown to people.
//!
//! A name in a `C` or `D` record is chosen by the peer. [`validate_name`] refuses everything that
//! cannot be a plain file name (the checks CVE-2018-20685 and CVE-2019-6111 call for); mapping a
//! valid name to a local file name is the caller's job (`transitus-ssh` runs it through its
//! path sanitizer as well).

/// Longest accepted name, in bytes (`NAME_MAX` on common file systems).
pub const MAX_NAME_BYTES: usize = 255;

/// Longest server text kept for display, in characters.
const MAX_DISPLAY_CHARS: usize = 240;

/// Why a name was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum NameError {
    #[error("the name is empty")]
    Empty,
    #[error("the name is longer than {MAX_NAME_BYTES} bytes")]
    TooLong,
    /// `.` and `..` would change the permissions of, or escape from, the target directory.
    #[error("`.` and `..` are not file names")]
    Dot,
    #[error("the name contains a path separator")]
    Separator,
    /// Control characters (newline, escape sequences, NUL) and bidirectional overrides.
    #[error("the name contains a control character")]
    Control,
    #[error("the name is not valid UTF-8")]
    NotUtf8,
}

/// Control characters and the Unicode bidirectional overrides, which can reorder what a name
/// looks like.
fn is_unsafe_char(c: char) -> bool {
    c.is_control() || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

/// Checks one file or directory name; see [`NameError`] for what is refused. Only `/` counts as
/// a separator here, since that is what the wire and the remote side use; the caller's path
/// sanitizer deals with local-only separators such as `\`.
pub fn validate_name(name: &str) -> Result<(), NameError> {
    if name.is_empty() {
        return Err(NameError::Empty);
    }
    if name.len() > MAX_NAME_BYTES {
        return Err(NameError::TooLong);
    }
    if name == "." || name == ".." {
        return Err(NameError::Dot);
    }
    if name.contains('/') {
        return Err(NameError::Separator);
    }
    if name.chars().any(is_unsafe_char) {
        return Err(NameError::Control);
    }
    Ok(())
}

/// [`validate_name`] for the raw bytes of a record.
pub fn validate_name_bytes(name: &[u8]) -> Result<&str, NameError> {
    let text = std::str::from_utf8(name).map_err(|_| NameError::NotUtf8)?;
    validate_name(text)?;
    Ok(text)
}

/// Makes server text safe to show: control characters and bidirectional overrides become `?`
/// (they could move the cursor or forge lines in a terminal-like widget, CVE-2019-6109 and
/// CVE-2019-6110), and the text is cut to a sensible length.
pub fn display_safe(text: &str) -> String {
    let mut out = String::new();
    for (count, c) in text.chars().enumerate() {
        if count == MAX_DISPLAY_CHARS {
            out.push_str("...");
            break;
        }
        out.push(if is_unsafe_char(c) { '?' } else { c });
    }
    out
}

/// [`display_safe`] for raw bytes (invalid UTF-8 becomes U+FFFD).
pub fn display_safe_bytes(bytes: &[u8]) -> String {
    display_safe(&String::from_utf8_lossy(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_names_are_accepted() {
        for name in ["file.txt", "a b", ".bashrc", "naïve", "..a", "a..", "x"] {
            assert_eq!(validate_name(name), Ok(()), "{name}");
        }
        assert_eq!(validate_name(&"a".repeat(MAX_NAME_BYTES)), Ok(()));
    }

    #[test]
    fn dot_names_are_refused() {
        assert_eq!(validate_name("."), Err(NameError::Dot));
        assert_eq!(validate_name(".."), Err(NameError::Dot));
        assert_eq!(validate_name(""), Err(NameError::Empty));
    }

    #[test]
    fn separators_and_control_characters_are_refused() {
        assert_eq!(validate_name("a/b"), Err(NameError::Separator));
        assert_eq!(validate_name("../x"), Err(NameError::Separator));
        assert_eq!(validate_name("/etc/passwd"), Err(NameError::Separator));
        for name in ["a\nb", "a\rb", "a\0b", "\u{1b}[2J", "a\u{7f}", "a\u{202e}b"] {
            assert_eq!(validate_name(name), Err(NameError::Control), "{name:?}");
        }
        assert_eq!(
            validate_name(&"a".repeat(MAX_NAME_BYTES + 1)),
            Err(NameError::TooLong)
        );
    }

    #[test]
    fn names_must_be_utf8() {
        assert_eq!(validate_name_bytes(b"ok"), Ok("ok"));
        assert_eq!(validate_name_bytes(&[0xff, 0xfe]), Err(NameError::NotUtf8));
    }

    #[test]
    fn displayed_text_has_no_control_characters_and_is_bounded() {
        assert_eq!(display_safe("a\u{1b}[31mb\r\nc"), "a?[31mb??c");
        let long = display_safe(&"x".repeat(1000));
        assert!(long.chars().count() < 250, "{}", long.len());
        assert!(long.ends_with("..."));
        assert_eq!(display_safe_bytes(b"ok\x00"), "ok?");
    }
}
