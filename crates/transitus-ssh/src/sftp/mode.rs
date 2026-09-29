//! POSIX permission helpers for the SFTP browser: parsing what the user types into the chmod
//! field and formatting modes the way `ls -l` and `chmod` do.

use super::EntryKind;

/// Bits `chmod` may set: the nine permission bits plus setuid, setgid and sticky.
pub const MODE_MASK: u32 = 0o7777;

/// Why a chmod entry was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ModeError {
    #[error("the permissions are empty")]
    Empty,
    #[error("the permissions must be 3 or 4 octal digits")]
    Length,
    #[error("the permissions may only contain the digits 0 to 7")]
    NotOctal,
}

/// Parses an octal mode such as `644`, `0755` or `2775`.
pub fn parse_mode(text: &str) -> Result<u32, ModeError> {
    let text = text.trim();
    if text.is_empty() {
        return Err(ModeError::Empty);
    }
    if !(3..=4).contains(&text.len()) {
        return Err(ModeError::Length);
    }
    if !text.chars().all(|c| ('0'..='7').contains(&c)) {
        return Err(ModeError::NotOctal);
    }
    u32::from_str_radix(text, 8).map_err(|_| ModeError::NotOctal)
}

/// `0755` style, always four digits.
pub fn octal(mode: u32) -> String {
    format!("{:04o}", mode & MODE_MASK)
}

/// `drwxr-xr-x` style, with `s`/`S` and `t`/`T` for setuid, setgid and sticky.
pub fn symbolic(kind: EntryKind, mode: u32) -> String {
    let type_char = match kind {
        EntryKind::File => '-',
        EntryKind::Dir => 'd',
        EntryKind::Symlink => 'l',
        EntryKind::Other => '?',
    };
    let mut out = String::with_capacity(10);
    out.push(type_char);
    // (read, write, exec, special bit, letter when the special bit is set with/without exec)
    let classes = [
        (0o400, 0o200, 0o100, 0o4000, 's', 'S'),
        (0o040, 0o020, 0o010, 0o2000, 's', 'S'),
        (0o004, 0o002, 0o001, 0o1000, 't', 'T'),
    ];
    for (read, write, exec, special, with_exec, without_exec) in classes {
        out.push(if mode & read != 0 { 'r' } else { '-' });
        out.push(if mode & write != 0 { 'w' } else { '-' });
        out.push(match (mode & special != 0, mode & exec != 0) {
            (true, true) => with_exec,
            (true, false) => without_exec,
            (false, true) => 'x',
            (false, false) => '-',
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn octal_modes_parse_with_three_or_four_digits() {
        assert_eq!(parse_mode("644"), Ok(0o644));
        assert_eq!(parse_mode(" 0755 "), Ok(0o755));
        assert_eq!(parse_mode("2775"), Ok(0o2775));
        assert_eq!(parse_mode("000"), Ok(0));
        assert_eq!(parse_mode("7777"), Ok(0o7777));
    }

    #[test]
    fn bad_modes_are_refused_with_a_reason() {
        assert_eq!(parse_mode(""), Err(ModeError::Empty));
        assert_eq!(parse_mode("  "), Err(ModeError::Empty));
        assert_eq!(parse_mode("64"), Err(ModeError::Length));
        assert_eq!(parse_mode("06444"), Err(ModeError::Length));
        assert_eq!(parse_mode("789"), Err(ModeError::NotOctal));
        assert_eq!(parse_mode("rwx"), Err(ModeError::NotOctal));
        assert_eq!(parse_mode("+x1"), Err(ModeError::NotOctal));
    }

    #[test]
    fn modes_format_like_ls_and_chmod() {
        assert_eq!(octal(0o644), "0644");
        assert_eq!(octal(0o100_755), "0755", "type bits are dropped");
        assert_eq!(symbolic(EntryKind::File, 0o644), "-rw-r--r--");
        assert_eq!(symbolic(EntryKind::Dir, 0o755), "drwxr-xr-x");
        assert_eq!(symbolic(EntryKind::Symlink, 0o777), "lrwxrwxrwx");
        assert_eq!(symbolic(EntryKind::Other, 0), "?---------");
    }

    #[test]
    fn special_bits_use_the_ls_letters() {
        assert_eq!(symbolic(EntryKind::File, 0o4755), "-rwsr-xr-x");
        assert_eq!(symbolic(EntryKind::File, 0o4644), "-rwSr--r--");
        assert_eq!(symbolic(EntryKind::Dir, 0o2775), "drwxrwsr-x");
        assert_eq!(symbolic(EntryKind::Dir, 0o1777), "drwxrwxrwt");
        assert_eq!(symbolic(EntryKind::Dir, 0o1776), "drwxrwxrwT");
    }
}
