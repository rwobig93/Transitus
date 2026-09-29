//! The exec command lines that start the remote side: `scp -t` (the remote is the sink, we
//! upload) and `scp -f` (the remote is the source, we download). The remote path is
//! attacker-influenced text going into a string a shell parses, so it is quoted here.

use super::error::ProtocolError;

/// Flags of the remote `scp` process.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CommandFlags {
    /// `-r`: directories are allowed (`D` and `E` records).
    pub recursive: bool,
    /// `-p`: modification times travel in `T` records.
    pub preserve_times: bool,
    /// `-d` (sink only): the target must be an existing directory; without it OpenSSH treats
    /// a missing target as the name of the file to create.
    pub target_is_directory: bool,
}

/// Characters that never need quoting for a POSIX shell (the set Python's `shlex.quote` keeps).
fn is_shell_safe(c: char) -> bool {
    c.is_ascii_alphanumeric()
        || matches!(c, '_' | '-' | '.' | '/' | ':' | '@' | '%' | '+' | '=' | ',')
}

/// Refuses paths that cannot be one command line argument.
fn check_path(path: &str) -> Result<(), ProtocolError> {
    if path.is_empty() {
        return Err(ProtocolError::BadRemotePath("is empty"));
    }
    if path.chars().any(char::is_control) {
        return Err(ProtocolError::BadRemotePath("contains a control character"));
    }
    Ok(())
}

/// Quotes `path` as one shell word. A path made only of safe characters is passed as is (so
/// devices that do not run a shell and take the command line literally, such as network
/// operating systems, see `flash:/image.bin` and not `'flash:/image.bin'`); anything else is
/// wrapped in single quotes with embedded quotes closed and escaped. A relative path that
/// starts with `-` gets `./` in front so it cannot be read as an option.
pub fn quote_path(path: &str) -> Result<String, ProtocolError> {
    check_path(path)?;
    let path = if path.starts_with('-') {
        format!("./{path}")
    } else {
        path.to_owned()
    };
    if path.chars().all(is_shell_safe) {
        return Ok(path);
    }
    let mut quoted = String::with_capacity(path.len() + 2);
    quoted.push('\'');
    for c in path.chars() {
        if c == '\'' {
            quoted.push_str("'\\''");
        } else {
            quoted.push(c);
        }
    }
    quoted.push('\'');
    Ok(quoted)
}

/// Escapes the characters `scp -f` would expand itself (OpenSSH's source side runs `glob(3)` on
/// its argument), so the path names exactly one file.
fn escape_glob(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for c in path.chars() {
        if matches!(c, '\\' | '*' | '?' | '[') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

fn flags_text(flags: CommandFlags, sink: bool) -> String {
    let mut text = String::new();
    if sink && flags.target_is_directory {
        text.push_str(" -d");
    }
    if flags.recursive {
        text.push_str(" -r");
    }
    if flags.preserve_times {
        text.push_str(" -p");
    }
    text
}

/// `scp -t [-d] [-r] [-p] <directory>`: the remote receives files into `directory`.
pub fn sink_command(directory: &str, flags: CommandFlags) -> Result<String, ProtocolError> {
    Ok(format!(
        "scp{} -t {}",
        flags_text(flags, true),
        quote_path(directory)?
    ))
}

/// `scp -f [-r] [-p] <path>`: the remote sends `path` (a file, or a directory with `-r`).
pub fn source_command(path: &str, flags: CommandFlags) -> Result<String, ProtocolError> {
    check_path(path)?;
    Ok(format!(
        "scp{} -f {}",
        flags_text(flags, false),
        quote_path(&escape_glob(path))?
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_paths_are_not_quoted() {
        for path in [
            "/tmp/a.txt",
            "flash:/image.bin",
            "rel/dir",
            "a@b_c-d+e=f,g%h",
        ] {
            assert_eq!(quote_path(path).as_deref(), Ok(path));
        }
    }

    #[test]
    fn hostile_paths_become_one_inert_word() {
        assert_eq!(quote_path("a b").unwrap(), "'a b'");
        assert_eq!(quote_path("x; rm -rf /").unwrap(), "'x; rm -rf /'");
        assert_eq!(quote_path("$(reboot)").unwrap(), "'$(reboot)'");
        assert_eq!(quote_path("`id`").unwrap(), "'`id`'");
        assert_eq!(quote_path("a\"b").unwrap(), "'a\"b'");
        assert_eq!(quote_path("it's").unwrap(), r"'it'\''s'");
        assert_eq!(
            quote_path("'; touch x; '").unwrap(),
            r"''\''; touch x; '\'''"
        );
        assert_eq!(quote_path("a\\b").unwrap(), "'a\\b'");
        assert_eq!(quote_path("~/x").unwrap(), "'~/x'");
    }

    #[test]
    fn a_leading_dash_cannot_be_an_option() {
        assert_eq!(quote_path("-rf").unwrap(), "./-rf");
        assert_eq!(quote_path("-a b").unwrap(), "'./-a b'");
    }

    #[test]
    fn unusable_paths_are_refused() {
        for path in ["", "a\nb", "a\0b", "a\u{1b}b", "a\rb"] {
            assert!(quote_path(path).is_err(), "{path:?}");
            assert!(source_command(path, CommandFlags::default()).is_err());
            assert!(sink_command(path, CommandFlags::default()).is_err());
        }
    }

    #[test]
    fn commands_carry_the_requested_flags() {
        let all = CommandFlags {
            recursive: true,
            preserve_times: true,
            target_is_directory: true,
        };
        assert_eq!(
            sink_command("/up load", all).unwrap(),
            "scp -d -r -p -t '/up load'"
        );
        assert_eq!(
            sink_command("/up", CommandFlags::default()).unwrap(),
            "scp -t /up"
        );
        assert_eq!(source_command("/d/f", all).unwrap(), "scp -r -p -f /d/f");
        assert_eq!(
            source_command("/d/a*b", CommandFlags::default()).unwrap(),
            r"scp -f '/d/a\*b'"
        );
    }
}
