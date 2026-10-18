//! The exec command lines that start the remote side: `scp -t` (the remote is the sink, we
//! upload) and `scp -f` (the remote is the source, we download).
//!
//! The remote path is attacker-influenced text going into a line the server's shell parses,
//! and OpenSSH's `scp` uses the word it receives as it is: `source()` and `sink()` in `scp.c`
//! hand it straight to `open(2)`/`stat(2)`, with no globbing and no unescaping. So the path must
//! reach `scp` as exactly one unchanged word, and nothing in it may be read as shell syntax.
//!
//! Which shell parses the line is not known in advance: a POSIX shell on Unix, `cmd.exe` or
//! PowerShell under Windows OpenSSH, another login shell such as fish, or none at all on
//! network gear that takes the line literally. A plain path (ASCII letters, digits and
//! `_-./:+=@`, starting with a letter, `/`, `_` or `.`) means itself to all of them and is sent
//! as it is. Anything else is single-quoted, which is only sound under a POSIX shell, so it is
//! only sent to a server whose shell answered [`RemoteShell::PROBE`] like one
//! ([`RemoteShell::Posix`]); for any other server it is refused
//! ([`ProtocolError::NeedsPosixShell`]).

use super::error::ProtocolError;

/// Longest remote path accepted, in bytes (`PATH_MAX` on common systems).
pub const MAX_REMOTE_PATH_BYTES: usize = 4096;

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

/// What parses the command line on the server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RemoteShell {
    /// A POSIX shell answered [`RemoteShell::PROBE`]: single quotes make any text one literal
    /// word.
    Posix,
    /// Anything else (`cmd.exe`, PowerShell, fish, a device without a shell, no answer): only
    /// plain paths are sent.
    Other,
}

/// What a POSIX shell prints for [`RemoteShell::PROBE`].
const POSIX_ANSWER: &[u8] = br"a\\b'c$d!e^f";

impl RemoteShell {
    /// A harmless command that depends on the rules the quoting depends on: inside single
    /// quotes `\`, `$`, `!` and `^` are literal, and `'\''` puts in a quote. `cmd.exe` strips
    /// the `^` and has no `printf`, PowerShell tokenizes the quotes differently, fish reads `\\`
    /// inside single quotes as one backslash, and a device without a shell refuses the command.
    pub const PROBE: &str = r"printf '%s\n' 'a\\b'\''c$d!e^f'";

    /// The shell that printed `stdout` in answer to [`RemoteShell::PROBE`]: POSIX only for
    /// the exact answer.
    pub fn from_probe_output(stdout: &[u8]) -> Self {
        let line = stdout.strip_suffix(b"\n").unwrap_or(stdout);
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line == POSIX_ANSWER {
            Self::Posix
        } else {
            Self::Other
        }
    }

    /// `path` as one word for this shell. A relative path that starts with `-` gets `./` in
    /// front so it cannot be read as an option. A plain path is passed as it is (so a device
    /// that takes the line literally sees `flash:/image.bin`, not `'flash:/image.bin'`); any
    /// other is single-quoted for a POSIX shell and refused for the rest.
    pub fn quote(self, path: &str) -> Result<String, ProtocolError> {
        check_path(path)?;
        let path = if path.starts_with('-') {
            format!("./{path}")
        } else {
            path.to_owned()
        };
        if is_plain(&path) {
            return Ok(path);
        }
        if self == Self::Other {
            return Err(ProtocolError::NeedsPosixShell);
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
}

/// Characters that mean themselves, unquoted, to a POSIX shell, fish, `cmd.exe`, PowerShell
/// and a device that takes the line literally.
fn is_plain_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '/' | ':' | '+' | '=' | '@')
}

/// Whether `word` needs no quoting under any shell. Its start must not read as a PowerShell
/// number (`1kb`, `.5`), splat (`@name`) or operator (`+`, `=`, `-`).
fn is_plain(word: &str) -> bool {
    let mut chars = word.chars();
    let start = match chars.next() {
        Some('.') => !chars.next().is_some_and(|c| c.is_ascii_digit()),
        Some(c) => c.is_ascii_alphabetic() || matches!(c, '/' | '_'),
        None => false,
    };
    start && word.chars().all(is_plain_char)
}

/// Refuses paths that cannot be one command line argument.
fn check_path(path: &str) -> Result<(), ProtocolError> {
    if path.is_empty() {
        return Err(ProtocolError::BadRemotePath("is empty"));
    }
    if path.chars().any(char::is_control) {
        return Err(ProtocolError::BadRemotePath("contains a control character"));
    }
    if path.len() > MAX_REMOTE_PATH_BYTES {
        return Err(ProtocolError::BadRemotePath("is too long"));
    }
    Ok(())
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
pub fn sink_command(
    directory: &str,
    flags: CommandFlags,
    shell: RemoteShell,
) -> Result<String, ProtocolError> {
    Ok(format!(
        "scp{} -t {}",
        flags_text(flags, true),
        shell.quote(directory)?
    ))
}

/// `scp -f [-r] [-p] <path>`: the remote sends `path` (a file, or a directory with `-r`).
pub fn source_command(
    path: &str,
    flags: CommandFlags,
    shell: RemoteShell,
) -> Result<String, ProtocolError> {
    Ok(format!(
        "scp{} -f {}",
        flags_text(flags, false),
        shell.quote(path)?
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    const POSIX: RemoteShell = RemoteShell::Posix;
    const OTHER: RemoteShell = RemoteShell::Other;

    #[test]
    fn plain_paths_are_not_quoted_for_any_shell() {
        for path in [
            "/tmp/a.txt",
            "flash:/image.bin",
            "rel/dir",
            "a@b_c-d+e=f",
            "C:/Users/x",
            "_x",
            "./1.txt",
            "../up",
        ] {
            assert_eq!(POSIX.quote(path).as_deref(), Ok(path));
            assert_eq!(OTHER.quote(path).as_deref(), Ok(path));
        }
    }

    #[test]
    fn hostile_paths_become_one_inert_posix_word() {
        assert_eq!(POSIX.quote("a b").unwrap(), "'a b'");
        assert_eq!(POSIX.quote("x; rm -rf /").unwrap(), "'x; rm -rf /'");
        assert_eq!(POSIX.quote("$(reboot)").unwrap(), "'$(reboot)'");
        assert_eq!(POSIX.quote("`id`").unwrap(), "'`id`'");
        assert_eq!(POSIX.quote("a\"b").unwrap(), "'a\"b'");
        assert_eq!(POSIX.quote("it's").unwrap(), r"'it'\''s'");
        assert_eq!(
            POSIX.quote("'; touch x; '").unwrap(),
            r"''\''; touch x; '\'''"
        );
        assert_eq!(POSIX.quote("a\\b").unwrap(), "'a\\b'");
        assert_eq!(POSIX.quote("~/x").unwrap(), "'~/x'");
        assert_eq!(POSIX.quote("a%b").unwrap(), "'a%b'");
    }

    #[test]
    fn glob_characters_are_sent_as_they_are_because_scp_does_not_expand_them() {
        assert_eq!(POSIX.quote("/d/photo[1].jpg").unwrap(), "'/d/photo[1].jpg'");
        assert_eq!(POSIX.quote("/d/a*b?\\c").unwrap(), "'/d/a*b?\\c'");
        assert_eq!(
            source_command("/d/a*b", CommandFlags::default(), POSIX).unwrap(),
            "scp -f '/d/a*b'"
        );
    }

    /// Names a third party could choose that `cmd.exe` (`& | < > ^ % ! ( ) "`, spaces) or
    /// PowerShell (`; & | $ ' " , @ ( ) { } # < >`, the backtick, typographic quotes and
    /// dashes, a leading number) would read as syntax or change.
    const NOT_FOR_CMD_OR_POWERSHELL: [&str; 27] = [
        "a&calc.txt",
        "a|b",
        "a<b",
        "a>b",
        "a^b",
        "%COMSPEC%",
        "a!PATH!b",
        "(a)",
        "a\"b",
        "a b",
        "x'; calc; '",
        "a;b",
        "$(calc)",
        "$env:x",
        "a`b",
        "a,b",
        "@splat",
        "{a}",
        "#comment",
        "a\u{2018}b",
        "a\u{201c}b",
        "a\u{2013}b",
        "1kb",
        "0x10",
        ".5",
        "+1",
        "=a",
    ];

    #[test]
    fn a_path_that_needs_quoting_is_refused_unless_the_shell_is_posix() {
        for path in NOT_FOR_CMD_OR_POWERSHELL {
            assert_eq!(
                OTHER.quote(path),
                Err(ProtocolError::NeedsPosixShell),
                "{path:?}"
            );
            assert!(source_command(path, CommandFlags::default(), OTHER).is_err());
            assert!(sink_command(path, CommandFlags::default(), OTHER).is_err());
            let quoted = POSIX.quote(path).unwrap();
            assert!(
                quoted.starts_with('\'') && quoted.ends_with('\''),
                "{quoted}"
            );
        }
    }

    #[test]
    fn a_leading_dash_cannot_be_an_option() {
        for shell in [POSIX, OTHER] {
            assert_eq!(shell.quote("-rf").unwrap(), "./-rf");
        }
        assert_eq!(POSIX.quote("-a b").unwrap(), "'./-a b'");
        assert!(OTHER.quote("-a b").is_err());
    }

    #[test]
    fn paths_longer_than_the_limit_are_refused() {
        let longest = format!("/{}", "a".repeat(MAX_REMOTE_PATH_BYTES - 1));
        let too_long = format!("{longest}a");
        for shell in [POSIX, OTHER] {
            assert_eq!(shell.quote(&longest).as_deref(), Ok(longest.as_str()));
            assert!(source_command(&longest, CommandFlags::default(), shell).is_ok());
            assert!(sink_command(&longest, CommandFlags::default(), shell).is_ok());
            assert_eq!(
                shell.quote(&too_long),
                Err(ProtocolError::BadRemotePath("is too long"))
            );
            assert_eq!(
                source_command(&too_long, CommandFlags::default(), shell),
                Err(ProtocolError::BadRemotePath("is too long"))
            );
            assert_eq!(
                sink_command(&too_long, CommandFlags::default(), shell),
                Err(ProtocolError::BadRemotePath("is too long"))
            );
        }
    }

    #[test]
    fn unusable_paths_are_refused() {
        for path in ["", "a\nb", "a\0b", "a\u{1b}b", "a\rb"] {
            for shell in [POSIX, OTHER] {
                assert!(
                    matches!(shell.quote(path), Err(ProtocolError::BadRemotePath(_))),
                    "{path:?}"
                );
                assert!(source_command(path, CommandFlags::default(), shell).is_err());
                assert!(sink_command(path, CommandFlags::default(), shell).is_err());
            }
        }
    }

    #[test]
    fn only_the_exact_posix_answer_to_the_probe_means_posix() {
        assert_eq!(
            RemoteShell::from_probe_output(b"a\\\\b'c$d!e^f\n"),
            RemoteShell::Posix
        );
        assert_eq!(
            RemoteShell::from_probe_output(b"a\\\\b'c$d!e^f\r\n"),
            RemoteShell::Posix
        );
        for answer in [
            &b""[..],
            // fish: `\\` inside single quotes is one backslash.
            b"a\\b'c$d!e^f\n",
            // `cmd.exe` with a `printf` on its path: the `^` is gone.
            b"a\\\\b'c$d!ef\n",
            b"'printf' is not recognized as an internal or external command\r\n",
            b"% Invalid input detected at '^' marker.\r\n",
            b"banner\na\\\\b'c$d!e^f\n",
            b"a\\\\b'c$d!e^f\nmore\n",
        ] {
            assert_eq!(
                RemoteShell::from_probe_output(answer),
                RemoteShell::Other,
                "{:?}",
                String::from_utf8_lossy(answer)
            );
        }
    }

    #[test]
    fn the_probe_is_one_harmless_command_for_cmd_and_powershell() {
        let probe = RemoteShell::PROBE;
        // No command separators, redirections or pipes, no `%` pair cmd.exe could expand, and
        // no PowerShell subexpression.
        assert!(!probe.contains(['&', '|', ';', '<', '>', '"', '`', '\n']));
        assert_eq!(probe.matches('%').count(), 1);
        assert!(!probe.contains("$("));
    }

    #[test]
    fn commands_carry_the_requested_flags() {
        let all = CommandFlags {
            recursive: true,
            preserve_times: true,
            target_is_directory: true,
        };
        assert_eq!(
            sink_command("/up load", all, POSIX).unwrap(),
            "scp -d -r -p -t '/up load'"
        );
        assert_eq!(
            sink_command("/up", CommandFlags::default(), OTHER).unwrap(),
            "scp -t /up"
        );
        assert_eq!(
            source_command("/d/f", all, OTHER).unwrap(),
            "scp -r -p -f /d/f"
        );
    }
}
