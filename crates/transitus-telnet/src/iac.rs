//! Byte-stream parser for the Telnet `IAC` (RFC 854) command layer.
//!
//! [`IacParser`] is a pure, synchronous state machine: bytes in, terminal
//! data and [`IacEvent`]s out. It treats every input byte as untrusted:
//! the only buffer that grows with server input is the subnegotiation
//! payload, hard-capped at [`MAX_SUBNEGOTIATION_LEN`]; no input can make it
//! panic; and a sequence split across reads (an `IAC` as the last byte of a
//! TCP segment, half a subnegotiation, ...) is carried in the parser state
//! until the next [`IacParser::feed`] instead of being misread as data.
//!
//! Malformed sequences are handled without losing sync:
//!
//! - `IAC` followed by a byte that is not a command is treated as that
//!   (unknown) command and dropped from the data stream.
//! - `IAC SE` outside a subnegotiation is ignored.
//! - A subnegotiation cut short by `IAC <not SE and not IAC>` is abandoned
//!   and the offending byte is parsed as a fresh command.
//! - A subnegotiation longer than the cap (or one that never sees its `SE`)
//!   is abandoned at the cap and parsing resumes in the data state, so a
//!   hostile server cannot make the client swallow the stream forever; the
//!   tail of the oversized payload then surfaces as ordinary data.

/// "Interpret As Command" escape byte.
pub const IAC: u8 = 255;
pub const DONT: u8 = 254;
pub const DO: u8 = 253;
pub const WONT: u8 = 252;
pub const WILL: u8 = 251;
pub const SB: u8 = 250;
pub const GA: u8 = 249;
pub const NOP: u8 = 241;
pub const SE: u8 = 240;

pub const CR: u8 = b'\r';
pub const LF: u8 = b'\n';
pub const NUL: u8 = 0;

/// Upper bound on a subnegotiation payload (the bytes between `IAC SB
/// <option>` and `IAC SE`, after unescaping doubled `IAC`s). The options
/// this crate speaks need at most a few dozen bytes.
pub const MAX_SUBNEGOTIATION_LEN: usize = 512;

/// The four option-negotiation verbs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verb {
    Will,
    Wont,
    Do,
    Dont,
}

impl Verb {
    /// The wire byte of this verb.
    pub fn byte(self) -> u8 {
        match self {
            Verb::Will => WILL,
            Verb::Wont => WONT,
            Verb::Do => DO,
            Verb::Dont => DONT,
        }
    }

    fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            WILL => Some(Verb::Will),
            WONT => Some(Verb::Wont),
            DO => Some(Verb::Do),
            DONT => Some(Verb::Dont),
            _ => None,
        }
    }
}

/// A protocol-level item recognised in the byte stream (terminal data is
/// returned separately by [`IacParser::feed`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IacEvent {
    /// `IAC <verb> <option>`.
    Negotiation { verb: Verb, option: u8 },
    /// A complete `IAC SB <option> <payload> IAC SE`, `IAC IAC` pairs in the
    /// payload already collapsed to a single 255.
    Subnegotiation { option: u8, payload: Vec<u8> },
    /// Any other two-byte command (`NOP`, `GA`, `AYT`, `DM`, ...).
    Command(u8),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Data,
    Iac,
    Negotiate(Verb),
    SbOption,
    SbData,
    SbIac,
}

/// Incremental `IAC` parser; see the [module docs](self).
#[derive(Debug)]
pub struct IacParser {
    state: State,
    sb_option: u8,
    sb_payload: Vec<u8>,
}

impl Default for IacParser {
    fn default() -> Self {
        Self::new()
    }
}

impl IacParser {
    pub fn new() -> Self {
        Self {
            state: State::Data,
            sb_option: 0,
            sb_payload: Vec::new(),
        }
    }

    /// Bytes currently held back in an unfinished subnegotiation. Never
    /// exceeds [`MAX_SUBNEGOTIATION_LEN`].
    pub fn buffered_len(&self) -> usize {
        self.sb_payload.len()
    }

    /// Consumes `input`, appending terminal data to `data` and recognised
    /// commands to `events`, in stream order per kind. `data` grows by at
    /// most `input.len()` bytes and `events` by at most one entry per two
    /// input bytes. An incomplete trailing sequence is retained and
    /// completed by a later call, so `input` may be split anywhere.
    pub fn feed(&mut self, input: &[u8], data: &mut Vec<u8>, events: &mut Vec<IacEvent>) {
        let mut rest = input;
        while let Some((&byte, tail)) = rest.split_first() {
            if self.state == State::Data {
                match rest.iter().position(|&b| b == IAC) {
                    None => {
                        data.extend_from_slice(rest);
                        return;
                    }
                    Some(at) => {
                        data.extend_from_slice(&rest[..at]);
                        rest = &rest[at + 1..];
                        self.state = State::Iac;
                    }
                }
            } else {
                self.step(byte, data, events);
                rest = tail;
            }
        }
    }

    fn step(&mut self, byte: u8, data: &mut Vec<u8>, events: &mut Vec<IacEvent>) {
        match self.state {
            State::Data => {
                // Handled by the bulk path in `feed`; kept total so a
                // future caller cannot reach an unreachable!().
                if byte == IAC {
                    self.state = State::Iac;
                } else {
                    data.push(byte);
                }
            }
            State::Iac => self.step_iac(byte, data, events),
            State::Negotiate(verb) => {
                events.push(IacEvent::Negotiation { verb, option: byte });
                self.state = State::Data;
            }
            State::SbOption => {
                if byte == IAC {
                    // `IAC SB IAC ..`: no option byte; restart on the IAC.
                    self.state = State::Iac;
                } else {
                    self.sb_option = byte;
                    self.sb_payload.clear();
                    self.state = State::SbData;
                }
            }
            State::SbData => {
                if byte == IAC {
                    self.state = State::SbIac;
                } else {
                    self.push_payload(byte);
                }
            }
            State::SbIac => match byte {
                SE => {
                    events.push(IacEvent::Subnegotiation {
                        option: self.sb_option,
                        payload: std::mem::take(&mut self.sb_payload),
                    });
                    self.state = State::Data;
                }
                IAC => {
                    self.state = State::SbData;
                    self.push_payload(IAC);
                }
                _ => {
                    // Truncated subnegotiation: drop it and treat this byte
                    // as the command following a fresh IAC.
                    self.sb_payload.clear();
                    self.state = State::Iac;
                    self.step_iac(byte, data, events);
                }
            },
        }
    }

    fn step_iac(&mut self, byte: u8, data: &mut Vec<u8>, events: &mut Vec<IacEvent>) {
        if let Some(verb) = Verb::from_byte(byte) {
            self.state = State::Negotiate(verb);
            return;
        }
        self.state = State::Data;
        match byte {
            IAC => data.push(IAC),
            SB => self.state = State::SbOption,
            SE => {}
            command => events.push(IacEvent::Command(command)),
        }
    }

    fn push_payload(&mut self, byte: u8) {
        if self.sb_payload.len() >= MAX_SUBNEGOTIATION_LEN {
            self.sb_payload.clear();
            self.state = State::Data;
        } else {
            self.sb_payload.push(byte);
        }
    }
}

/// Encodes outbound terminal input for the wire: every `IAC` byte is
/// doubled, and when `cr_nul` is set (the peer has not agreed to `BINARY`
/// for our direction) a `CR` not followed by `LF` gets a `NUL` appended, as
/// RFC 854's NVT rules require. A `CR` in the last position of `src` is
/// treated as not followed by `LF`.
pub fn escape_into(src: &[u8], out: &mut Vec<u8>, cr_nul: bool) {
    for (index, &byte) in src.iter().enumerate() {
        out.push(byte);
        match byte {
            IAC => out.push(IAC),
            CR if cr_nul && src.get(index + 1) != Some(&LF) => out.push(NUL),
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(chunks: &[&[u8]]) -> (Vec<u8>, Vec<IacEvent>, IacParser) {
        let mut parser = IacParser::new();
        let (mut data, mut events) = (Vec::new(), Vec::new());
        for chunk in chunks {
            parser.feed(chunk, &mut data, &mut events);
        }
        (data, events, parser)
    }

    fn neg(verb: Verb, option: u8) -> IacEvent {
        IacEvent::Negotiation { verb, option }
    }

    /// Small deterministic generator so the property tests need no
    /// dependency and reproduce exactly from a seed.
    struct Xorshift(u64);

    impl Xorshift {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }

        fn below(&mut self, bound: usize) -> usize {
            (self.next() % bound as u64) as usize
        }
    }

    fn random_chunks<'a>(rng: &mut Xorshift, mut input: &'a [u8]) -> Vec<&'a [u8]> {
        let mut chunks = Vec::new();
        while !input.is_empty() {
            let take = (1 + rng.below(7)).min(input.len());
            let (head, tail) = input.split_at(take);
            chunks.push(head);
            input = tail;
        }
        chunks
    }

    #[test]
    fn plain_bytes_pass_through_unmodified() {
        let payload: Vec<u8> = (0u8..=254).collect();
        let (data, events, _) = parse(&[&payload]);
        assert_eq!(data, payload);
        assert!(events.is_empty());
    }

    #[test]
    fn doubled_iac_is_one_data_byte() {
        let (data, events, _) = parse(&[&[b'a', IAC, IAC, b'b']]);
        assert_eq!(data, vec![b'a', IAC, b'b']);
        assert!(events.is_empty());
    }

    #[test]
    fn negotiation_verbs_are_recognised() {
        let (data, events, _) =
            parse(&[&[IAC, WILL, 1, IAC, WONT, 3, IAC, DO, 24, IAC, DONT, 31, b'x']]);
        assert_eq!(data, b"x");
        assert_eq!(
            events,
            vec![
                neg(Verb::Will, 1),
                neg(Verb::Wont, 3),
                neg(Verb::Do, 24),
                neg(Verb::Dont, 31)
            ]
        );
    }

    #[test]
    fn subnegotiation_collapses_escaped_iac() {
        let (data, events, parser) = parse(&[&[IAC, SB, 31, 0, IAC, IAC, 0, 24, IAC, SE]]);
        assert!(data.is_empty());
        assert_eq!(
            events,
            vec![IacEvent::Subnegotiation {
                option: 31,
                payload: vec![0, IAC, 0, 24]
            }]
        );
        assert_eq!(parser.buffered_len(), 0);
    }

    #[test]
    fn other_commands_are_events_not_data() {
        let (data, events, _) = parse(&[&[b'a', IAC, NOP, IAC, GA, b'b']]);
        assert_eq!(data, b"ab");
        assert_eq!(events, vec![IacEvent::Command(NOP), IacEvent::Command(GA)]);
    }

    #[test]
    fn iac_split_at_every_boundary_matches_single_shot() {
        let stream = [
            b'h', b'i', IAC, IAC, IAC, WILL, 1, b'!', IAC, SB, 24, 1, IAC, SE, IAC, NOP, b'z',
        ];
        let expected = parse(&[&stream]);
        for cut in 1..stream.len() {
            let (head, tail) = stream.split_at(cut);
            let got = parse(&[head, tail]);
            assert_eq!(got.0, expected.0, "data differs when split at {cut}");
            assert_eq!(got.1, expected.1, "events differ when split at {cut}");
        }
        let one_by_one: Vec<&[u8]> = stream.chunks(1).collect();
        let got = parse(&one_by_one);
        assert_eq!((got.0, got.1), (expected.0, expected.1));
    }

    #[test]
    fn trailing_iac_is_held_until_the_next_chunk() {
        let (data, events, _) = parse(&[b"ab\xff", &[WILL, 1]]);
        assert_eq!(data, b"ab");
        assert_eq!(events, vec![neg(Verb::Will, 1)]);

        // A lone trailing IAC produces nothing yet - and is not data.
        let (data, events, _) = parse(&[b"ab\xff"]);
        assert_eq!(data, b"ab");
        assert!(events.is_empty());
    }

    #[test]
    fn unterminated_subnegotiation_is_buffered_then_completed() {
        let (data, events, parser) = parse(&[&[IAC, SB, 24, 1]]);
        assert!(data.is_empty() && events.is_empty());
        assert_eq!(parser.buffered_len(), 1);

        let (_, events, _) = parse(&[&[IAC, SB, 24, 1], &[IAC, SE]]);
        assert_eq!(
            events,
            vec![IacEvent::Subnegotiation {
                option: 24,
                payload: vec![1]
            }]
        );
    }

    // --- malformed-input regressions ---------------------------------

    #[test]
    fn regression_sb_interrupted_by_command_recovers_on_that_command() {
        // `IAC SB 24 1 IAC NOP` is not a valid end for the subnegotiation:
        // it is dropped and the NOP is still delivered, then data resumes.
        let (data, events, parser) = parse(&[&[IAC, SB, 24, 1, IAC, NOP, b'o', b'k']]);
        assert_eq!(data, b"ok");
        assert_eq!(events, vec![IacEvent::Command(NOP)]);
        assert_eq!(parser.buffered_len(), 0);
    }

    #[test]
    fn regression_sb_interrupted_by_negotiation_recovers_on_that_negotiation() {
        let (data, events, _) = parse(&[&[IAC, SB, 24, 1, IAC, DO, 3, b'k']]);
        assert_eq!(data, b"k");
        assert_eq!(events, vec![neg(Verb::Do, 3)]);
    }

    #[test]
    fn regression_stray_se_and_missing_option_byte_are_ignored() {
        let (data, events, _) = parse(&[&[b'a', IAC, SE, b'b', IAC, SB, IAC, SE, b'c']]);
        assert_eq!(data, b"abc");
        assert!(events.is_empty());
    }

    #[test]
    fn regression_oversized_subnegotiation_is_capped_and_stream_recovers() {
        let mut stream = vec![IAC, SB, 24];
        stream.extend(std::iter::repeat_n(b'A', MAX_SUBNEGOTIATION_LEN * 4));
        let (data, events, parser) = parse(&[&stream]);
        assert!(events.is_empty(), "an oversized SB must not be delivered");
        assert!(parser.buffered_len() <= MAX_SUBNEGOTIATION_LEN);
        assert!(
            !data.is_empty(),
            "parsing must resume as data after the cap, not swallow the stream"
        );
        assert!(data.len() < stream.len());
    }

    #[test]
    fn regression_subnegotiation_never_buffers_past_the_cap() {
        let mut parser = IacParser::new();
        let (mut data, mut events) = (Vec::new(), Vec::new());
        parser.feed(&[IAC, SB, 24], &mut data, &mut events);
        for _ in 0..(MAX_SUBNEGOTIATION_LEN * 3) {
            parser.feed(b"A", &mut data, &mut events);
            assert!(parser.buffered_len() <= MAX_SUBNEGOTIATION_LEN);
        }
    }

    #[test]
    fn regression_iac_run_and_odd_commands_do_not_panic() {
        let inputs: [&[u8]; 6] = [
            &[IAC],
            &[IAC, IAC, IAC],
            &[IAC, IAC, IAC, IAC, IAC],
            &[IAC, 0, IAC, 1, IAC, 200, IAC, 249],
            &[IAC, SB],
            &[IAC, SB, IAC, IAC, IAC, IAC, IAC],
        ];
        for input in inputs {
            let _ = parse(&[input]);
        }
    }

    // --- property tests ----------------------------------------------

    #[test]
    fn property_escaped_payload_round_trips_under_random_chunking() {
        let mut rng = Xorshift(0x9E37_79B9_7F4A_7C15);
        for _ in 0..500 {
            let len = rng.below(200);
            // Heavy on 255 so escapes are frequent and often adjacent.
            let payload: Vec<u8> = (0..len)
                .map(|_| {
                    if rng.below(4) == 0 {
                        IAC
                    } else {
                        rng.next() as u8
                    }
                })
                .collect();
            let mut wire = Vec::new();
            escape_into(&payload, &mut wire, false);

            let chunks = random_chunks(&mut rng, &wire);
            let (data, events, parser) = parse(&chunks);
            assert_eq!(data, payload, "terminal data was corrupted");
            assert!(events.is_empty(), "data was misparsed as a command");
            assert_eq!(parser.buffered_len(), 0);
        }
    }

    #[test]
    fn property_arbitrary_bytes_never_panic_and_chunking_is_irrelevant() {
        let mut rng = Xorshift(0x1234_5678_9ABC_DEF1);
        // Bias toward the bytes the state machine reacts to.
        let special = [IAC, IAC, SB, SE, WILL, WONT, DO, DONT, NOP, 0, 1, 24, 31];
        for _ in 0..1000 {
            let len = rng.below(300);
            let input: Vec<u8> = (0..len)
                .map(|_| {
                    if rng.below(3) == 0 {
                        special[rng.below(special.len())]
                    } else {
                        rng.next() as u8
                    }
                })
                .collect();

            let whole = parse(&[&input]);
            let chunks = random_chunks(&mut rng, &input);
            let split = parse(&chunks);

            assert_eq!(whole.0, split.0, "data depends on chunking");
            assert_eq!(whole.1, split.1, "events depend on chunking");
            assert!(whole.0.len() <= input.len());
            assert!(whole.2.buffered_len() <= MAX_SUBNEGOTIATION_LEN);
        }
    }

    // --- encoder -------------------------------------------------------

    #[test]
    fn escape_doubles_iac() {
        let mut out = Vec::new();
        escape_into(&[1, IAC, 2, IAC, IAC], &mut out, false);
        assert_eq!(out, vec![1, IAC, IAC, 2, IAC, IAC, IAC, IAC]);
    }

    #[test]
    fn escape_appends_nul_to_bare_cr_only_in_non_binary_mode() {
        let mut out = Vec::new();
        escape_into(b"a\rb\r\nc\r", &mut out, true);
        assert_eq!(out, b"a\r\0b\r\nc\r\0");

        let mut out = Vec::new();
        escape_into(b"a\rb\r\nc\r", &mut out, false);
        assert_eq!(out, b"a\rb\r\nc\r");
    }
}
