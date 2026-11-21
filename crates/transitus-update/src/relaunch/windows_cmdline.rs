use std::io;

#[cfg(any(windows, test))]
const QUOTE: u16 = b'"' as u16;
#[cfg(any(windows, test))]
const BACKSLASH: u16 = b'\\' as u16;
#[cfg(any(windows, test))]
const SPACE: u16 = b' ' as u16;

/// Appends `arg` to a Windows command line so `CommandLineToArgvW` and the MSVC runtime read it
/// back unchanged: quoted when empty or holding whitespace or quotes, backslashes doubled before
/// a quote.
#[cfg(any(windows, test))]
pub(crate) fn push_windows_arg(line: &mut Vec<u16>, arg: &[u16]) {
    let plain = !arg.is_empty()
        && !arg
            .iter()
            .any(|&unit| matches!(unit, 0x20 | 0x09 | 0x0A | 0x0B | 0x22));
    if plain {
        line.extend_from_slice(arg);
        return;
    }
    line.push(QUOTE);
    let mut backslashes = 0usize;
    for &unit in arg {
        if unit == BACKSLASH {
            backslashes += 1;
            continue;
        }
        let repeat = if unit == QUOTE {
            backslashes * 2 + 1
        } else {
            backslashes
        };
        line.extend(std::iter::repeat_n(BACKSLASH, repeat));
        line.push(unit);
        backslashes = 0;
    }
    line.extend(std::iter::repeat_n(BACKSLASH, backslashes * 2));
    line.push(QUOTE);
}

/// The arguments as one Windows parameter string (no program name).
#[cfg(any(windows, test))]
pub(crate) fn windows_arguments(args: &[Vec<u16>]) -> io::Result<Vec<u16>> {
    let mut line = Vec::new();
    for (index, arg) in args.iter().enumerate() {
        if arg.contains(&0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "an argument contains a NUL character",
            ));
        }
        if index > 0 {
            line.push(SPACE);
        }
        push_windows_arg(&mut line, arg);
    }
    Ok(line)
}

/// A full Windows command line: the quoted program, then the arguments.
#[cfg(any(windows, test))]
pub(crate) fn windows_command_line(program: &[u16], args: &[Vec<u16>]) -> io::Result<Vec<u16>> {
    if program.contains(&QUOTE) || program.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the program path contains a quote or NUL character",
        ));
    }
    let mut line = vec![QUOTE];
    line.extend_from_slice(program);
    line.push(QUOTE);
    let arguments = windows_arguments(args)?;
    if !arguments.is_empty() {
        line.push(SPACE);
        line.extend(arguments);
    }
    Ok(line)
}
