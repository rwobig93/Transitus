//! [`TelnetSession`]: the [`IacParser`] and [`Negotiator`] wired together as
//! one synchronous, I/O-free unit - what the transport's read task drives
//! and what [`fuzz_session`] exercises.

use crate::config::TelnetConfig;
use crate::iac::{IacEvent, IacParser, escape_into};
use crate::negotiate::{NegotiatedOptions, Negotiator};

/// One connection's protocol state.
#[derive(Debug)]
pub struct TelnetSession {
    parser: IacParser,
    negotiator: Negotiator,
    events: Vec<IacEvent>,
}

impl TelnetSession {
    pub fn new(config: &TelnetConfig, window: (u16, u16)) -> Self {
        Self {
            parser: IacParser::new(),
            negotiator: Negotiator::new(&config.terminal_type, window, config.request_binary),
            events: Vec::new(),
        }
    }

    /// The bytes to send right after connecting.
    pub fn start(&mut self) -> Vec<u8> {
        let mut out = Vec::new();
        self.negotiator.start(&mut out);
        out
    }

    /// Processes bytes read from the server: terminal data is appended to
    /// `data`, protocol replies (negotiation answers, subnegotiation
    /// responses) to `replies`. `input` may end anywhere, including inside
    /// a command.
    pub fn receive(&mut self, input: &[u8], data: &mut Vec<u8>, replies: &mut Vec<u8>) {
        self.events.clear();
        self.parser.feed(input, data, &mut self.events);
        for event in &self.events {
            self.negotiator.handle(event, replies);
        }
    }

    /// Records a new window size; returns the `NAWS` report to send (empty
    /// while `NAWS` is not negotiated).
    pub fn set_window(&mut self, cols: u16, rows: u16) -> Vec<u8> {
        let mut out = Vec::new();
        self.negotiator.set_window(cols, rows, &mut out);
        out
    }

    /// Encodes outbound terminal input (`IAC` doubling, and `CR NUL` unless
    /// `BINARY` is on for our direction).
    pub fn encode_input(&self, src: &[u8], out: &mut Vec<u8>) {
        escape_into(src, out, !self.negotiator.binary_local());
    }

    /// Whether outbound data is currently 8-bit clean.
    pub fn binary_local(&self) -> bool {
        self.negotiator.binary_local()
    }

    pub fn options(&self) -> NegotiatedOptions {
        self.negotiator.options()
    }
}

/// Fuzz entry point: feeds `input` through a fresh [`TelnetSession`] twice,
/// once in a single call and once split into chunks whose sizes are taken
/// from the first bytes of `input`, and panics if the terminal data or the
/// protocol replies differ, if data grows beyond the input, or if the
/// parser buffers past its bound. Any panic (including one from inside the
/// parser or negotiator) is a finding for a cargo-fuzz target calling this.
///
/// The first [`FUZZ_CHUNK_SELECTORS`] bytes are the chunk-size selectors
/// and are also part of the stream being parsed.
pub fn fuzz_session(input: &[u8]) {
    let config = TelnetConfig::default();

    let mut whole = TelnetSession::new(&config, (80, 24));
    let (mut whole_data, mut whole_replies) = (Vec::new(), Vec::new());
    whole.receive(input, &mut whole_data, &mut whole_replies);

    let mut chunked = TelnetSession::new(&config, (80, 24));
    let (mut chunked_data, mut chunked_replies) = (Vec::new(), Vec::new());
    let selectors = &input[..input.len().min(FUZZ_CHUNK_SELECTORS)];
    let mut rest = input;
    let mut turn = 0usize;
    while !rest.is_empty() {
        let selector = selectors
            .get(turn % FUZZ_CHUNK_SELECTORS)
            .copied()
            .unwrap_or(0);
        let take = (usize::from(selector) % 16 + 1).min(rest.len());
        let (head, tail) = rest.split_at(take);
        chunked.receive(head, &mut chunked_data, &mut chunked_replies);
        rest = tail;
        turn += 1;
    }

    assert_eq!(
        whole_data, chunked_data,
        "terminal data depends on chunking"
    );
    assert_eq!(whole_replies, chunked_replies, "replies depend on chunking");
    assert_eq!(whole.options(), chunked.options());
    assert!(
        whole_data.len() <= input.len(),
        "data grew beyond the input"
    );
    assert!(
        whole.parser.buffered_len() <= crate::iac::MAX_SUBNEGOTIATION_LEN,
        "parser buffered past its bound"
    );
    // Each input byte can provoke at most a small constant number of reply
    // bytes (a TTYPE answer is the largest); more than that is amplification.
    assert!(
        whole_replies.len() <= input.len().saturating_mul(REPLY_AMPLIFICATION_LIMIT) + 64,
        "reply amplification"
    );
}

/// Number of leading input bytes [`fuzz_session`] uses as chunk-size
/// selectors.
pub const FUZZ_CHUNK_SELECTORS: usize = 8;

/// Loose ceiling on reply bytes per input byte checked by [`fuzz_session`]:
/// the largest reply is a TTYPE answer (about `MAX_TERMINAL_TYPE_LEN + 6`
/// bytes) to the shortest trigger (`IAC SB TTYPE SEND IAC SE`, 6 bytes).
const REPLY_AMPLIFICATION_LIMIT: usize = 16;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::iac::{DO, IAC, SB, SE, WILL};
    use crate::negotiate::{OPT_ECHO, OPT_TTYPE};

    #[test]
    fn negotiation_and_data_flow_through_one_call() {
        let mut session = TelnetSession::new(&TelnetConfig::default(), (80, 24));
        let (mut data, mut replies) = (Vec::new(), Vec::new());
        session.receive(
            &[b'l', b'o', IAC, WILL, OPT_ECHO, b'g', b'i', b'n'],
            &mut data,
            &mut replies,
        );
        assert_eq!(data, b"login");
        assert_eq!(replies, [IAC, DO, OPT_ECHO]);
        assert!(session.options().remote_echo);
    }

    #[test]
    fn negotiation_split_across_receive_calls_still_replies() {
        let mut session = TelnetSession::new(&TelnetConfig::default(), (80, 24));
        let (mut data, mut replies) = (Vec::new(), Vec::new());
        session.receive(&[IAC], &mut data, &mut replies);
        session.receive(&[WILL], &mut data, &mut replies);
        assert!(replies.is_empty());
        session.receive(&[OPT_ECHO], &mut data, &mut replies);
        assert_eq!(replies, [IAC, DO, OPT_ECHO]);
        assert!(data.is_empty());
    }

    #[test]
    fn encode_input_follows_the_binary_option() {
        let mut session = TelnetSession::new(&TelnetConfig::default(), (80, 24));
        let mut out = Vec::new();
        session.encode_input(b"a\r\xff", &mut out);
        assert_eq!(out, [b'a', b'\r', 0, IAC, IAC]);

        let (mut data, mut replies) = (Vec::new(), Vec::new());
        session.receive(&[IAC, DO, 0], &mut data, &mut replies);
        assert!(session.binary_local());
        out.clear();
        session.encode_input(b"a\r\xff", &mut out);
        assert_eq!(out, [b'a', b'\r', IAC, IAC]);
    }

    #[test]
    fn fuzz_entry_point_accepts_hostile_streams() {
        let mut oversized = vec![IAC, SB, OPT_TTYPE];
        oversized.extend(std::iter::repeat_n(0xAA, 4096));
        let inputs: Vec<Vec<u8>> = vec![
            vec![],
            vec![IAC],
            vec![IAC; 1000],
            vec![IAC, SB, OPT_TTYPE, 1, IAC, SE],
            [
                &[IAC, DO, OPT_TTYPE][..],
                &[IAC, SB, OPT_TTYPE, 1, IAC, SE].repeat(200),
            ]
            .concat(),
            oversized,
            (0..=255u8).cycle().take(2000).collect(),
        ];
        for input in inputs {
            fuzz_session(&input);
        }
    }

    #[test]
    fn fuzz_entry_point_accepts_pseudo_random_streams() {
        let mut state = 0x2545_F491_4F6C_DD1Du64;
        for _ in 0..500 {
            let mut input = Vec::new();
            for _ in 0..(state % 200) {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                input.push([IAC, SB, SE, DO, OPT_TTYPE, 1, state as u8][(state >> 8) as usize % 7]);
            }
            fuzz_session(&input);
            state = state.wrapping_add(1);
        }
    }
}
