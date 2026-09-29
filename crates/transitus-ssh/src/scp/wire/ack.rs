//! The one-byte acknowledgements a peer sends after every step, as the source (uploading) side
//! sees them: `0x00` ok, `0x01 <text>\n` warning, `0x02 <text>\n` fatal.

use super::MAX_LINE_BYTES;
use super::error::ProtocolError;
use super::name::display_safe_bytes;

/// What the peer answered.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Ack {
    Ok,
    /// The step failed but the peer is still there. The text is safe to show.
    Warning(String),
    /// The peer gives up. The text is safe to show.
    Fatal(String),
}

impl Ack {
    /// `Ok(())` for [`Ack::Ok`], the matching [`ProtocolError`] otherwise.
    pub fn into_result(self) -> Result<(), ProtocolError> {
        match self {
            Self::Ok => Ok(()),
            Self::Warning(text) => Err(ProtocolError::RemoteWarning(text)),
            Self::Fatal(text) => Err(ProtocolError::RemoteFatal(text)),
        }
    }
}

#[derive(Debug)]
enum State {
    Start,
    Message { fatal: bool, line: Vec<u8> },
}

/// Sans-IO decoder of one acknowledgement at a time. Feed it whatever arrived; it consumes only
/// the bytes of the current acknowledgement, so anything after it stays with the caller.
#[derive(Debug)]
pub struct AckDecoder {
    state: State,
}

impl Default for AckDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl AckDecoder {
    pub fn new() -> Self {
        Self {
            state: State::Start,
        }
    }

    /// Consumes bytes from `data`; returns how many and the acknowledgement once it is complete
    /// (the decoder is then ready for the next one). The text of a message is bounded by
    /// [`MAX_LINE_BYTES`], and any other first byte is refused.
    pub fn feed(&mut self, data: &[u8]) -> Result<(usize, Option<Ack>), ProtocolError> {
        let mut used = 0;
        while used < data.len() {
            match &mut self.state {
                State::Start => {
                    let byte = data[used];
                    used += 1;
                    match byte {
                        0 => return Ok((used, Some(Ack::Ok))),
                        1 | 2 => {
                            self.state = State::Message {
                                fatal: byte == 2,
                                line: Vec::new(),
                            };
                        }
                        other => return Err(ProtocolError::UnexpectedByte(other)),
                    }
                }
                State::Message { fatal, line } => {
                    let rest = &data[used..];
                    let end = rest.iter().position(|byte| *byte == b'\n');
                    let take = end.unwrap_or(rest.len());
                    if line.len() + take > MAX_LINE_BYTES {
                        return Err(ProtocolError::LineTooLong);
                    }
                    line.extend_from_slice(&rest[..take]);
                    used += take;
                    if end.is_some() {
                        used += 1;
                        let text = display_safe_bytes(line);
                        let ack = if *fatal {
                            Ack::Fatal(text)
                        } else {
                            Ack::Warning(text)
                        };
                        self.state = State::Start;
                        return Ok((used, Some(ack)));
                    }
                }
            }
        }
        Ok((used, None))
    }

    /// Whether an acknowledgement has been started but not finished (end of stream in this
    /// state is a truncated message).
    pub fn is_mid_message(&self) -> bool {
        matches!(self.state, State::Message { .. })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_zero_byte_is_ok_and_leaves_the_rest_alone() {
        let mut decoder = AckDecoder::new();
        assert_eq!(decoder.feed(&[0, 9, 9]), Ok((1, Some(Ack::Ok))));
        assert_eq!(decoder.feed(&[]), Ok((0, None)));
    }

    #[test]
    fn messages_are_decoded_across_chunks_and_sanitized() {
        let mut decoder = AckDecoder::new();
        assert_eq!(decoder.feed(b"\x01scp: a"), Ok((7, None)));
        assert!(decoder.is_mid_message());
        assert_eq!(
            decoder.feed(b"\x1b[2Jb\nX"),
            Ok((6, Some(Ack::Warning("scp: a?[2Jb".into()))))
        );
        assert!(!decoder.is_mid_message());
        assert_eq!(
            decoder.feed(b"\x02gone\n"),
            Ok((6, Some(Ack::Fatal("gone".into()))))
        );
    }

    #[test]
    fn unknown_first_bytes_and_long_messages_are_refused() {
        assert_eq!(
            AckDecoder::new().feed(b"C0644 1 x\n"),
            Err(ProtocolError::UnexpectedByte(b'C'))
        );
        let mut long = vec![1u8];
        long.extend(std::iter::repeat_n(b'x', MAX_LINE_BYTES + 1));
        assert_eq!(
            AckDecoder::new().feed(&long),
            Err(ProtocolError::LineTooLong)
        );
        let mut exact = vec![1u8];
        exact.extend(std::iter::repeat_n(b'x', MAX_LINE_BYTES));
        exact.push(b'\n');
        assert!(matches!(
            AckDecoder::new().feed(&exact),
            Ok((_, Some(Ack::Warning(_))))
        ));
    }

    #[test]
    fn an_ack_converts_to_a_result() {
        assert_eq!(Ack::Ok.into_result(), Ok(()));
        assert_eq!(
            Ack::Warning("w".into()).into_result(),
            Err(ProtocolError::RemoteWarning("w".into()))
        );
        assert_eq!(
            Ack::Fatal("f".into()).into_result(),
            Err(ProtocolError::RemoteFatal("f".into()))
        );
    }
}
