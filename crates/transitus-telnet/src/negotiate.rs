//! Per-option Telnet negotiation for the options a terminal client needs:
//! `BINARY` (RFC 856), `ECHO` (857), `SGA` (858), `TTYPE` (1091) and `NAWS`
//! (1073). Every other option is refused.
//!
//! Each option tracks the two directions independently ("us" is the option
//! enabled on our side, answered with `WILL`/`WONT`; "him" is the server's
//! side, answered with `DO`/`DONT`) using the RFC 1143 "Q method" state
//! machine, so a reply is only ever sent for a real state change and two
//! peers cannot get stuck in a negotiation loop.
//!
//! [`Negotiator`] performs no I/O: callers hand it parsed [`IacEvent`]s and
//! send whatever bytes it appends to the output buffer.

use crate::iac::{IAC, IacEvent, SB, SE, Verb, escape_into};

pub const OPT_BINARY: u8 = 0;
pub const OPT_ECHO: u8 = 1;
pub const OPT_SGA: u8 = 3;
pub const OPT_TTYPE: u8 = 24;
pub const OPT_NAWS: u8 = 31;

/// `TTYPE` subnegotiation qualifiers.
const TTYPE_IS: u8 = 0;
const TTYPE_SEND: u8 = 1;

/// Longest terminal type string sent (RFC 1091 names are short; `TERM`
/// values in terminfo are well below this).
pub const MAX_TERMINAL_TYPE_LEN: usize = 40;

/// Used when the configured terminal type has no usable characters.
pub const FALLBACK_TERMINAL_TYPE: &str = "xterm-256color";

const TRACKED: [u8; 5] = [OPT_BINARY, OPT_ECHO, OPT_SGA, OPT_TTYPE, OPT_NAWS];
const BINARY_INDEX: usize = 0;
const ECHO_INDEX: usize = 1;
const SGA_INDEX: usize = 2;
const NAWS_INDEX: usize = 4;
const TTYPE_INDEX: usize = 3;

/// RFC 1143 option state for one direction. This client never asks to turn
/// an option off, so only the `WANTYES` half of the RFC's table is needed
/// (`WantYes` = we asked to enable and await the answer); the `WANTNO`
/// states and the queued "opposite" variants cannot arise.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Q {
    No,
    Yes,
    WantYes,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct OptionState {
    us: Q,
    him: Q,
}

/// Which options are currently in effect, for UI and tests.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NegotiatedOptions {
    /// The server echoes what we type (`WILL ECHO` accepted): the client
    /// must not echo locally.
    pub remote_echo: bool,
    /// The server suppresses go-ahead on its output.
    pub sga_remote: bool,
    /// We suppress go-ahead on our output.
    pub sga_local: bool,
    /// The server sends 8-bit binary data.
    pub binary_remote: bool,
    /// We send 8-bit binary data (no `CR NUL` translation).
    pub binary_local: bool,
    /// We report window size changes.
    pub naws: bool,
    /// We answer terminal type requests.
    pub terminal_type: bool,
}

/// Negotiation state machine; see the [module docs](self).
#[derive(Debug)]
pub struct Negotiator {
    states: [OptionState; TRACKED.len()],
    terminal_type: Vec<u8>,
    window: (u16, u16),
    request_binary: bool,
}

impl Negotiator {
    /// `terminal_type` is reduced to printable ASCII and truncated to
    /// [`MAX_TERMINAL_TYPE_LEN`]; an empty result falls back to
    /// [`FALLBACK_TERMINAL_TYPE`]. With `request_binary` set, [`start`]
    /// also asks for `BINARY` in both directions.
    ///
    /// [`start`]: Negotiator::start
    pub fn new(terminal_type: &str, window: (u16, u16), request_binary: bool) -> Self {
        let mut terminal_type: Vec<u8> = terminal_type
            .bytes()
            .filter(u8::is_ascii_graphic)
            .take(MAX_TERMINAL_TYPE_LEN)
            .collect();
        if terminal_type.is_empty() {
            terminal_type = FALLBACK_TERMINAL_TYPE.as_bytes().to_vec();
        }
        Self {
            states: [OptionState {
                us: Q::No,
                him: Q::No,
            }; TRACKED.len()],
            terminal_type,
            window,
            request_binary,
        }
    }

    /// The terminal type string that will be reported.
    pub fn terminal_type(&self) -> &str {
        std::str::from_utf8(&self.terminal_type).unwrap_or(FALLBACK_TERMINAL_TYPE)
    }

    /// Appends the opening offers a client sends right after connecting:
    /// `DO SGA`, `WILL TTYPE`, `WILL NAWS` (and `DO`/`WILL BINARY` if
    /// requested). Options are only reported once the server agrees.
    pub fn start(&mut self, out: &mut Vec<u8>) {
        self.request_him(OPT_SGA, out);
        self.request_us(OPT_TTYPE, out);
        self.request_us(OPT_NAWS, out);
        if self.request_binary {
            self.request_him(OPT_BINARY, out);
            self.request_us(OPT_BINARY, out);
        }
    }

    fn request_him(&mut self, option: u8, out: &mut Vec<u8>) {
        if let Some(index) = index_of(option)
            && self.states[index].him == Q::No
        {
            self.states[index].him = Q::WantYes;
            out.extend_from_slice(&[IAC, Verb::Do.byte(), option]);
        }
    }

    fn request_us(&mut self, option: u8, out: &mut Vec<u8>) {
        if let Some(index) = index_of(option)
            && self.states[index].us == Q::No
        {
            self.states[index].us = Q::WantYes;
            out.extend_from_slice(&[IAC, Verb::Will.byte(), option]);
        }
    }

    /// Reacts to one parsed event, appending any reply bytes to `out`.
    pub fn handle(&mut self, event: &IacEvent, out: &mut Vec<u8>) {
        match event {
            IacEvent::Negotiation { verb, option } => self.negotiate(*verb, *option, out),
            IacEvent::Subnegotiation { option, payload } => {
                if *option == OPT_TTYPE
                    && payload.first() == Some(&TTYPE_SEND)
                    && self.states[TTYPE_INDEX].us == Q::Yes
                {
                    out.extend_from_slice(&[IAC, SB, OPT_TTYPE, TTYPE_IS]);
                    out.extend_from_slice(&self.terminal_type);
                    out.extend_from_slice(&[IAC, SE]);
                }
            }
            // NOP, GA, AYT and friends need no reply from a terminal client.
            IacEvent::Command(_) => {}
        }
    }

    fn negotiate(&mut self, verb: Verb, option: u8, out: &mut Vec<u8>) {
        let Some(index) = index_of(option) else {
            // Unknown option: refuse requests, never answer refusals (so
            // two stateless peers cannot ping-pong).
            match verb {
                Verb::Will => out.extend_from_slice(&[IAC, Verb::Dont.byte(), option]),
                Verb::Do => out.extend_from_slice(&[IAC, Verb::Wont.byte(), option]),
                Verb::Wont | Verb::Dont => {}
            }
            return;
        };
        let naws_was_on = self.states[NAWS_INDEX].us == Q::Yes;
        let state = &mut self.states[index];
        match verb {
            Verb::Will => enable(
                &mut state.him,
                accepts_him(option),
                Verb::Do,
                Verb::Dont,
                option,
                out,
            ),
            Verb::Wont => disable(&mut state.him, Verb::Dont, option, out),
            Verb::Do => enable(
                &mut state.us,
                accepts_us(option),
                Verb::Will,
                Verb::Wont,
                option,
                out,
            ),
            Verb::Dont => disable(&mut state.us, Verb::Wont, option, out),
        }
        if !naws_was_on && self.states[NAWS_INDEX].us == Q::Yes {
            self.push_window(out);
        }
    }

    /// Records a new window size and, if `NAWS` is active, appends the
    /// `IAC SB NAWS ... IAC SE` report for it.
    pub fn set_window(&mut self, cols: u16, rows: u16, out: &mut Vec<u8>) {
        self.window = (cols, rows);
        if self.states[NAWS_INDEX].us == Q::Yes {
            self.push_window(out);
        }
    }

    fn push_window(&self, out: &mut Vec<u8>) {
        let (cols, rows) = self.window;
        let [c_hi, c_lo] = cols.to_be_bytes();
        let [r_hi, r_lo] = rows.to_be_bytes();
        out.extend_from_slice(&[IAC, SB, OPT_NAWS]);
        escape_into(&[c_hi, c_lo, r_hi, r_lo], out, false);
        out.extend_from_slice(&[IAC, SE]);
    }

    /// Whether outbound data is 8-bit clean, so `CR NUL` translation must
    /// be skipped.
    pub fn binary_local(&self) -> bool {
        self.states[BINARY_INDEX].us == Q::Yes
    }

    /// A snapshot of which options are currently in effect.
    pub fn options(&self) -> NegotiatedOptions {
        let on = |q: Q| q == Q::Yes;

        NegotiatedOptions {
            remote_echo: on(self.states[ECHO_INDEX].him),
            sga_remote: on(self.states[SGA_INDEX].him),
            sga_local: on(self.states[SGA_INDEX].us),
            binary_remote: on(self.states[BINARY_INDEX].him),
            binary_local: on(self.states[BINARY_INDEX].us),
            naws: on(self.states[NAWS_INDEX].us),
            terminal_type: on(self.states[TTYPE_INDEX].us),
        }
    }
}

fn index_of(option: u8) -> Option<usize> {
    TRACKED.iter().position(|&tracked| tracked == option)
}

/// Options we are willing to have the server enable on its side.
fn accepts_him(option: u8) -> bool {
    matches!(option, OPT_ECHO | OPT_SGA | OPT_BINARY)
}

/// Options we are willing to enable on our side.
fn accepts_us(option: u8) -> bool {
    matches!(option, OPT_SGA | OPT_BINARY | OPT_NAWS | OPT_TTYPE)
}

fn send(verb: Verb, option: u8, out: &mut Vec<u8>) {
    out.extend_from_slice(&[IAC, verb.byte(), option]);
}

/// The peer asked to enable (`WILL` for him, `DO` for us) - RFC 1143 table.
fn enable(q: &mut Q, accept: bool, yes: Verb, no: Verb, option: u8, out: &mut Vec<u8>) {
    match *q {
        Q::No => {
            if accept {
                *q = Q::Yes;
                send(yes, option, out);
            } else {
                send(no, option, out);
            }
        }
        Q::Yes => {}
        Q::WantYes => *q = Q::Yes,
    }
}

/// The peer asked to disable (`WONT` for him, `DONT` for us).
fn disable(q: &mut Q, no: Verb, option: u8, out: &mut Vec<u8>) {
    match *q {
        Q::No => {}
        Q::Yes => {
            *q = Q::No;
            send(no, option, out);
        }
        Q::WantYes => *q = Q::No,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::iac::{DO, DONT, WILL, WONT};

    fn negotiator() -> Negotiator {
        Negotiator::new("vt100", (80, 24), false)
    }

    fn reply(negotiator: &mut Negotiator, event: IacEvent) -> Vec<u8> {
        let mut out = Vec::new();
        negotiator.handle(&event, &mut out);
        out
    }

    fn neg(verb: Verb, option: u8) -> IacEvent {
        IacEvent::Negotiation { verb, option }
    }

    #[test]
    fn opening_offer_asks_for_sga_ttype_and_naws() {
        let mut n = negotiator();
        let mut out = Vec::new();
        n.start(&mut out);
        assert_eq!(
            out,
            [IAC, DO, OPT_SGA, IAC, WILL, OPT_TTYPE, IAC, WILL, OPT_NAWS]
        );
    }

    #[test]
    fn opening_offer_adds_binary_only_when_requested() {
        let mut n = Negotiator::new("vt100", (80, 24), true);
        let mut out = Vec::new();
        n.start(&mut out);
        assert_eq!(&out[9..], [IAC, DO, OPT_BINARY, IAC, WILL, OPT_BINARY]);
    }

    #[test]
    fn server_will_echo_sga_binary_are_accepted_with_do() {
        for option in [OPT_ECHO, OPT_SGA, OPT_BINARY] {
            let mut n = negotiator();
            assert_eq!(
                reply(&mut n, neg(Verb::Will, option)),
                [IAC, DO, option],
                "WILL {option}"
            );
        }
    }

    #[test]
    fn server_will_for_options_we_do_not_want_is_refused() {
        for option in [OPT_NAWS, OPT_TTYPE, 5, 200] {
            let mut n = negotiator();
            assert_eq!(
                reply(&mut n, neg(Verb::Will, option)),
                [IAC, DONT, option],
                "WILL {option}"
            );
        }
    }

    #[test]
    fn server_do_for_sga_binary_ttype_is_accepted_with_will() {
        for option in [OPT_SGA, OPT_BINARY, OPT_TTYPE] {
            let mut n = negotiator();
            assert_eq!(
                reply(&mut n, neg(Verb::Do, option)),
                [IAC, WILL, option],
                "DO {option}"
            );
        }
    }

    #[test]
    fn server_do_echo_and_unknown_options_are_refused_with_wont() {
        for option in [OPT_ECHO, 5, 39, 201] {
            let mut n = negotiator();
            assert_eq!(
                reply(&mut n, neg(Verb::Do, option)),
                [IAC, WONT, option],
                "DO {option}"
            );
        }
    }

    #[test]
    fn server_do_naws_is_accepted_and_followed_by_the_window_size() {
        let mut n = negotiator();
        assert_eq!(
            reply(&mut n, neg(Verb::Do, OPT_NAWS)),
            [
                IAC, WILL, OPT_NAWS, IAC, SB, OPT_NAWS, 0, 80, 0, 24, IAC, SE
            ]
        );
    }

    #[test]
    fn repeated_requests_do_not_repeat_replies() {
        let mut n = negotiator();
        assert_eq!(reply(&mut n, neg(Verb::Will, OPT_SGA)), [IAC, DO, OPT_SGA]);
        assert!(reply(&mut n, neg(Verb::Will, OPT_SGA)).is_empty());
        assert_eq!(
            reply(&mut n, neg(Verb::Do, OPT_BINARY)),
            [IAC, WILL, OPT_BINARY]
        );
        assert!(reply(&mut n, neg(Verb::Do, OPT_BINARY)).is_empty());
    }

    #[test]
    fn server_answers_to_our_own_offers_are_silent_but_take_effect() {
        let mut n = negotiator();
        n.start(&mut Vec::new());
        assert!(reply(&mut n, neg(Verb::Will, OPT_SGA)).is_empty());
        assert!(reply(&mut n, neg(Verb::Do, OPT_TTYPE)).is_empty());
        // Our WILL NAWS was accepted: the window size follows, no WILL again.
        assert_eq!(
            reply(&mut n, neg(Verb::Do, OPT_NAWS)),
            [IAC, SB, OPT_NAWS, 0, 80, 0, 24, IAC, SE]
        );
        let options = n.options();
        assert!(options.sga_remote && options.terminal_type && options.naws);
    }

    #[test]
    fn server_refusals_of_our_offers_are_not_answered() {
        let mut n = negotiator();
        n.start(&mut Vec::new());
        assert!(reply(&mut n, neg(Verb::Dont, OPT_NAWS)).is_empty());
        assert!(reply(&mut n, neg(Verb::Wont, OPT_SGA)).is_empty());
        assert!(reply(&mut n, neg(Verb::Dont, OPT_TTYPE)).is_empty());
        assert_eq!(n.options(), NegotiatedOptions::default());
        // NAWS stays off: resizing reports nothing.
        let mut out = Vec::new();
        n.set_window(100, 40, &mut out);
        assert!(out.is_empty());
    }

    #[test]
    fn server_disabling_an_active_option_is_acknowledged() {
        let mut n = negotiator();
        reply(&mut n, neg(Verb::Will, OPT_ECHO));
        assert!(n.options().remote_echo);
        assert_eq!(
            reply(&mut n, neg(Verb::Wont, OPT_ECHO)),
            [IAC, DONT, OPT_ECHO]
        );
        assert!(!n.options().remote_echo);

        reply(&mut n, neg(Verb::Do, OPT_BINARY));
        assert_eq!(
            reply(&mut n, neg(Verb::Dont, OPT_BINARY)),
            [IAC, WONT, OPT_BINARY]
        );
        assert!(!n.binary_local());
    }

    #[test]
    fn options_snapshot_tracks_each_direction() {
        let mut n = negotiator();
        reply(&mut n, neg(Verb::Will, OPT_ECHO));
        reply(&mut n, neg(Verb::Will, OPT_SGA));
        reply(&mut n, neg(Verb::Do, OPT_SGA));
        reply(&mut n, neg(Verb::Will, OPT_BINARY));
        reply(&mut n, neg(Verb::Do, OPT_BINARY));
        reply(&mut n, neg(Verb::Do, OPT_NAWS));
        reply(&mut n, neg(Verb::Do, OPT_TTYPE));
        assert_eq!(
            n.options(),
            NegotiatedOptions {
                remote_echo: true,
                sga_remote: true,
                sga_local: true,
                binary_remote: true,
                binary_local: true,
                naws: true,
                terminal_type: true,
            }
        );
        assert!(n.binary_local());
    }

    #[test]
    fn ttype_send_is_answered_with_the_configured_terminal_type() {
        let mut n = negotiator();
        reply(&mut n, neg(Verb::Do, OPT_TTYPE));
        let mut expected = vec![IAC, SB, OPT_TTYPE, 0];
        expected.extend_from_slice(b"vt100");
        expected.extend_from_slice(&[IAC, SE]);
        let send = IacEvent::Subnegotiation {
            option: OPT_TTYPE,
            payload: vec![1],
        };
        assert_eq!(reply(&mut n, send.clone()), expected);
        // RFC 1091: repeated SENDs get the same answer.
        assert_eq!(reply(&mut n, send), expected);
    }

    #[test]
    fn ttype_send_is_ignored_unless_the_option_is_on() {
        let mut n = negotiator();
        let send = IacEvent::Subnegotiation {
            option: OPT_TTYPE,
            payload: vec![1],
        };
        assert!(reply(&mut n, send).is_empty());
    }

    #[test]
    fn ttype_ignores_non_send_qualifiers_and_empty_payloads() {
        let mut n = negotiator();
        reply(&mut n, neg(Verb::Do, OPT_TTYPE));
        for payload in [vec![], vec![0], vec![2, 1]] {
            let event = IacEvent::Subnegotiation {
                option: OPT_TTYPE,
                payload,
            };
            assert!(reply(&mut n, event).is_empty());
        }
    }

    #[test]
    fn terminal_type_is_sanitised() {
        assert_eq!(
            Negotiator::new("xterm\r\n\u{ff}x", (1, 1), false).terminal_type(),
            "xtermx"
        );
        assert_eq!(
            Negotiator::new("", (1, 1), false).terminal_type(),
            FALLBACK_TERMINAL_TYPE
        );
        assert_eq!(
            Negotiator::new(" \u{7}", (1, 1), false).terminal_type(),
            FALLBACK_TERMINAL_TYPE
        );
        let long = "a".repeat(200);
        assert_eq!(
            Negotiator::new(&long, (1, 1), false).terminal_type().len(),
            MAX_TERMINAL_TYPE_LEN
        );
    }

    #[test]
    fn resize_reports_new_dimensions_only_while_naws_is_on() {
        let mut n = negotiator();
        let mut out = Vec::new();
        n.set_window(100, 30, &mut out);
        assert!(out.is_empty(), "NAWS not negotiated yet");

        // Negotiating now reports the size recorded above, not 80x24.
        assert_eq!(
            reply(&mut n, neg(Verb::Do, OPT_NAWS)),
            [
                IAC, WILL, OPT_NAWS, IAC, SB, OPT_NAWS, 0, 100, 0, 30, IAC, SE
            ]
        );
        n.set_window(132, 43, &mut out);
        assert_eq!(out, [IAC, SB, OPT_NAWS, 0, 132, 0, 43, IAC, SE]);
    }

    #[test]
    fn naws_dimensions_containing_255_are_escaped() {
        let mut n = negotiator();
        reply(&mut n, neg(Verb::Do, OPT_NAWS));
        let mut out = Vec::new();
        n.set_window(255, 0x01FF, &mut out);
        assert_eq!(out, [IAC, SB, OPT_NAWS, 0, IAC, IAC, 1, IAC, IAC, IAC, SE]);
    }

    #[test]
    fn server_reversing_a_pending_offer_settles_quietly() {
        let mut n = negotiator();
        n.start(&mut Vec::new());
        // We asked WILL TTYPE (WantYes); the server says DO then DONT then
        // DO again in one burst: end state must be consistent and quiet.
        assert!(reply(&mut n, neg(Verb::Do, OPT_TTYPE)).is_empty());
        assert_eq!(
            reply(&mut n, neg(Verb::Dont, OPT_TTYPE)),
            [IAC, WONT, OPT_TTYPE]
        );
        assert!(!n.options().terminal_type);
        assert_eq!(
            reply(&mut n, neg(Verb::Do, OPT_TTYPE)),
            [IAC, WILL, OPT_TTYPE]
        );
        assert!(n.options().terminal_type);
    }

    #[test]
    fn option_index_constants_match_the_tracked_order() {
        assert_eq!(TRACKED[BINARY_INDEX], OPT_BINARY);
        assert_eq!(TRACKED[ECHO_INDEX], OPT_ECHO);
        assert_eq!(TRACKED[SGA_INDEX], OPT_SGA);
        assert_eq!(TRACKED[TTYPE_INDEX], OPT_TTYPE);
        assert_eq!(TRACKED[NAWS_INDEX], OPT_NAWS);
    }

    #[test]
    fn plain_commands_get_no_reply() {
        let mut n = negotiator();
        assert!(reply(&mut n, IacEvent::Command(crate::iac::NOP)).is_empty());
        assert!(reply(&mut n, IacEvent::Command(crate::iac::GA)).is_empty());
    }
}
