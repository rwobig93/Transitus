//! Errors of the SCP wire codec. Every string in them that came from the peer has been through
//! [`display_safe`](super::name::display_safe), so the messages are safe to show.

use super::MAX_LINE_BYTES;
use super::name::NameError;

/// Why a byte sequence from the peer was refused. All of these are fatal for the transfer: the
/// codec fails closed and never tries to resynchronize with a peer that broke the protocol.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ProtocolError {
    #[error("a protocol line is longer than {MAX_LINE_BYTES} bytes")]
    LineTooLong,
    #[error("unexpected byte 0x{0:02x} where a record was expected")]
    UnexpectedByte(u8),
    #[error("malformed `{record}` record: {reason}")]
    Malformed { record: char, reason: &'static str },
    #[error("refused name: {0}")]
    Name(#[from] NameError),
    #[error("the file is {size} bytes, more than the limit of {limit}")]
    FileTooLarge { size: u64, limit: u64 },
    #[error("the transfer is larger than the limit of {0} bytes in total")]
    TotalTooLarge(u64),
    #[error("the transfer has more than {0} files and directories")]
    TooManyEntries(usize),
    #[error("directories are nested deeper than {0} levels")]
    TooDeep(usize),
    /// The server offered a top-level name other than the one requested (CVE-2019-6111).
    #[error("the server sent `{got}` but `{expected}` was requested")]
    UnexpectedName { got: String, expected: String },
    #[error("the server sent a directory, but directory transfers are not enabled")]
    DirectoryNotAllowed,
    #[error("the server sent data after the requested transfer was complete")]
    TrailingData,
    #[error("the server ended a directory that was never opened")]
    UnbalancedEnd,
    #[error("a times record was not followed by a file or directory")]
    DanglingTimes,
    #[error("bad status byte 0x{0:02x} after the file data")]
    BadStatus(u8),
    #[error("the server closed the connection in the middle of a transfer")]
    UnexpectedEof,
    /// A `0x01` message: the peer could not do something but did not give up.
    #[error("{0}")]
    RemoteWarning(String),
    /// A `0x02` message: the peer gave up.
    #[error("{0}")]
    RemoteFatal(String),
    #[error("the remote path {0}")]
    BadRemotePath(&'static str),
    /// The path needs quoting and the server's shell is not known to be a POSIX shell.
    #[error(
        "the server's shell is not a POSIX shell (for example Windows cmd or PowerShell, or a \
         device without a shell), so a remote path may only use letters, digits and `_-./:+=@` \
         and must start with a letter, `/`, `_` or `.`"
    )]
    NeedsPosixShell,
}
