//! The control records of the protocol: `C` (file), `D` (directory), `E` (end of directory) and
//! `T` (times). One record is one line, `<letter><fields>\n`; [`Record::parse`] takes the line
//! without its newline.

use super::error::ProtocolError;
use super::name::{validate_name, validate_name_bytes};

/// Largest mode the wire can carry: four octal digits.
const MODE_MAX: u32 = 0o7777;

/// The values of a `T` record (`T<mtime> <mtime_usec> <atime> <atime_usec>`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Times {
    pub mtime: u64,
    pub mtime_usec: u32,
    pub atime: u64,
    pub atime_usec: u32,
}

impl Times {
    /// Times with whole seconds only.
    pub fn new(mtime: u64, atime: u64) -> Self {
        Self {
            mtime,
            mtime_usec: 0,
            atime,
            atime_usec: 0,
        }
    }
}

/// One control record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Record {
    /// `C<mode> <size> <name>`: a file of `size` bytes follows.
    File { mode: u32, size: u64, name: String },
    /// `D<mode> 0 <name>`: enter a directory.
    Dir { mode: u32, name: String },
    /// `E`: leave the directory entered last.
    EndDir,
    /// `T...`: the modification and access time of the next file or directory.
    Times(Times),
}

fn malformed(record: char, reason: &'static str) -> ProtocolError {
    ProtocolError::Malformed { record, reason }
}

/// A run of ASCII digits as a `u64` no larger than `i64::MAX` (what OpenSSH accepts).
fn decimal(record: char, digits: &[u8]) -> Result<u64, ProtocolError> {
    if digits.is_empty() || digits.len() > 19 || !digits.iter().all(u8::is_ascii_digit) {
        return Err(malformed(record, "a number is not 1 to 19 decimal digits"));
    }
    let mut value: u64 = 0;
    for digit in digits {
        value = value * 10 + u64::from(digit - b'0');
    }
    if value > i64::MAX as u64 {
        return Err(malformed(record, "a number is out of range"));
    }
    Ok(value)
}

fn usec(record: char, digits: &[u8]) -> Result<u32, ProtocolError> {
    let value = decimal(record, digits)?;
    u32::try_from(value)
        .ok()
        .filter(|micros| *micros <= 999_999)
        .ok_or_else(|| malformed(record, "microseconds are out of range"))
}

impl Record {
    /// Parses one record line (without the newline). Names are validated with
    /// [`validate_name`]; sizes, modes and times are range checked.
    pub fn parse(line: &[u8]) -> Result<Self, ProtocolError> {
        let Some((&kind, rest)) = line.split_first() else {
            return Err(malformed('?', "the line is empty"));
        };
        match kind {
            b'C' | b'D' => Self::parse_entry(kind as char, rest),
            b'E' if rest.is_empty() => Ok(Self::EndDir),
            b'E' => Err(malformed('E', "unexpected text after the record letter")),
            b'T' => Self::parse_times(rest),
            other => Err(ProtocolError::UnexpectedByte(other)),
        }
    }

    fn parse_entry(kind: char, rest: &[u8]) -> Result<Self, ProtocolError> {
        // `0644 <size> <name>`: exactly four octal digits, like every OpenSSH peer sends.
        let (mode, rest) = rest
            .split_at_checked(4)
            .ok_or_else(|| malformed(kind, "the record is too short"))?;
        if !mode.iter().all(|digit| (b'0'..=b'7').contains(digit)) {
            return Err(malformed(kind, "the mode is not four octal digits"));
        }
        let mode = mode
            .iter()
            .fold(0u32, |acc, digit| (acc << 3) | u32::from(digit - b'0'));
        let rest = rest
            .strip_prefix(b" ")
            .ok_or_else(|| malformed(kind, "no space after the mode"))?;
        let space = rest
            .iter()
            .position(|byte| *byte == b' ')
            .ok_or_else(|| malformed(kind, "no space after the size"))?;
        let size = decimal(kind, &rest[..space])?;
        let name = validate_name_bytes(&rest[space + 1..])?.to_owned();
        Ok(if kind == 'C' {
            Self::File { mode, size, name }
        } else {
            // The size field of a directory record carries nothing (peers send 0); ignoring
            // it is what OpenSSH does too.
            Self::Dir { mode, name }
        })
    }

    fn parse_times(rest: &[u8]) -> Result<Self, ProtocolError> {
        let mut fields = rest.split(|byte| *byte == b' ');
        let mut next = |what: &'static str| fields.next().ok_or_else(|| malformed('T', what));
        let mtime = decimal('T', next("the modification time is missing")?)?;
        let mtime_usec = usec('T', next("the modification microseconds are missing")?)?;
        let atime = decimal('T', next("the access time is missing")?)?;
        let atime_usec = usec('T', next("the access microseconds are missing")?)?;
        if fields.next().is_some() {
            return Err(malformed('T', "unexpected text after the fields"));
        }
        Ok(Self::Times(Times {
            mtime,
            mtime_usec,
            atime,
            atime_usec,
        }))
    }

    /// The record as sent on the wire, newline included. Refuses a name the peer would
    /// misparse (newlines, separators, control characters).
    pub fn encode(&self) -> Result<Vec<u8>, ProtocolError> {
        Ok(match self {
            Self::File { mode, size, name } => {
                validate_name(name)?;
                format!("C{:04o} {size} {name}\n", mode & MODE_MAX).into_bytes()
            }
            Self::Dir { mode, name } => {
                validate_name(name)?;
                format!("D{:04o} 0 {name}\n", mode & MODE_MAX).into_bytes()
            }
            Self::EndDir => b"E\n".to_vec(),
            Self::Times(times) => format!(
                "T{} {} {} {}\n",
                times.mtime, times.mtime_usec, times.atime, times.atime_usec
            )
            .into_bytes(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::super::name::NameError;
    use super::*;

    fn file(mode: u32, size: u64, name: &str) -> Record {
        Record::File {
            mode,
            size,
            name: name.into(),
        }
    }

    #[test]
    fn a_file_record_parses_with_a_64_bit_size() {
        assert_eq!(
            Record::parse(b"C0644 5368709120 big file.bin"),
            Ok(file(0o644, 5_368_709_120, "big file.bin"))
        );
        assert_eq!(
            Record::parse(b"C0755 9223372036854775807 x"),
            Ok(file(0o755, i64::MAX as u64, "x"))
        );
        assert!(Record::parse(b"C0644 9223372036854775808 x").is_err());
        assert!(Record::parse(b"C0644 99999999999999999999 x").is_err());
    }

    #[test]
    fn directory_end_and_times_records_parse() {
        assert_eq!(
            Record::parse(b"D0755 0 sub"),
            Ok(Record::Dir {
                mode: 0o755,
                name: "sub".into()
            })
        );
        assert_eq!(Record::parse(b"E"), Ok(Record::EndDir));
        assert_eq!(
            Record::parse(b"T1700000000 250 1700000001 0"),
            Ok(Record::Times(Times {
                mtime: 1_700_000_000,
                mtime_usec: 250,
                atime: 1_700_000_001,
                atime_usec: 0
            }))
        );
    }

    #[test]
    fn malformed_records_are_refused() {
        for line in [
            &b""[..],
            b"C",
            b"C644 1 x",
            b"C0644",
            b"C0644 1",
            b"C0644x1 x",
            b"C0648 1 x",
            b"C0644  1 x",
            b"C0644 -1 x",
            b"C0644 +1 x",
            b"C0644 1x x",
            b"C0644 1 ",
            b"E ",
            b"Ex",
            b"T1 2 3",
            b"T1 2 3 4 5",
            b"T1 1000000 3 4",
            b"T a 0 b 0",
            b"Q0644 1 x",
            b"\x00",
            b"\x01error",
        ] {
            assert!(
                Record::parse(line).is_err(),
                "{:?}",
                String::from_utf8_lossy(line)
            );
        }
    }

    #[test]
    fn names_are_validated_in_records() {
        assert_eq!(
            Record::parse(b"C0644 1 .."),
            Err(ProtocolError::Name(NameError::Dot))
        );
        assert_eq!(
            Record::parse(b"D0755 0 ."),
            Err(ProtocolError::Name(NameError::Dot))
        );
        assert_eq!(
            Record::parse(b"C0644 1 ../../etc/passwd"),
            Err(ProtocolError::Name(NameError::Separator))
        );
        assert_eq!(
            Record::parse(b"C0644 1 a\x1b[2Jb"),
            Err(ProtocolError::Name(NameError::Control))
        );
        assert_eq!(
            Record::parse(b"C0644 1 \xff"),
            Err(ProtocolError::Name(NameError::NotUtf8))
        );
    }

    #[test]
    fn encoding_round_trips_and_refuses_unrepresentable_names() {
        for record in [
            file(0o644, 0, "empty"),
            file(0o600, u64::from(u32::MAX) + 1, "over 4 GiB"),
            Record::Dir {
                mode: 0o755,
                name: "d".into(),
            },
            Record::EndDir,
            Record::Times(Times::new(1, 2)),
        ] {
            let bytes = record.encode().unwrap();
            assert_eq!(bytes.last(), Some(&b'\n'));
            assert_eq!(Record::parse(&bytes[..bytes.len() - 1]), Ok(record));
        }
        assert_eq!(
            file(0o644, 1, "new\nline").encode(),
            Err(ProtocolError::Name(NameError::Control))
        );
        assert!(file(0o644, 1, "a/b").encode().is_err());
        assert!(file(0o644, 1, "").encode().is_err());
        assert_eq!(
            file(0o644, 7, "f").encode().unwrap(),
            b"C0644 7 f\n".to_vec()
        );
    }
}
