//! The quick-connect bar's input: a protocol and a `host[:port]` entry that starts an ad hoc
//! connection without a saved profile.
//!
//! Accepted forms: `host`, `host:port`, `192.0.2.1:2222`, `[2001:db8::1]`, `[2001:db8::1]:2222`
//! and a bare IPv6 address (`2001:db8::1`, which has no port). Anything else, including URLs
//! and `user@host`, is refused rather than guessed at. Only the request is built here; making
//! the connection is the terminal integration's job.

use std::fmt;
use std::net::Ipv6Addr;

use crate::strings;

/// The longest host name DNS allows.
const MAX_HOST_LEN: usize = 253;

/// A protocol the quick-connect bar offers: the network protocols that need only a host.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum QuickProtocol {
    #[default]
    Ssh,
    Telnet,
    Rdp,
    Vnc,
}

impl QuickProtocol {
    pub const ALL: [QuickProtocol; 4] = [Self::Ssh, Self::Telnet, Self::Rdp, Self::Vnc];

    /// The port used when the entry has none.
    pub const fn default_port(self) -> u16 {
        match self {
            Self::Ssh => 22,
            Self::Telnet => 23,
            Self::Rdp => 3389,
            Self::Vnc => 5900,
        }
    }
}

impl fmt::Display for QuickProtocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(strings::quick_protocol_label(*self))
    }
}

/// A request to connect to `host:port` over `protocol` without a saved session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuickConnect {
    pub protocol: QuickProtocol,
    /// The host name or address; an IPv6 address has no brackets.
    pub host: String,
    pub port: u16,
}

/// Why an entry is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuickConnectError {
    Empty,
    InvalidHost,
    InvalidPort,
}

/// Turns the bar's text into a request.
pub fn parse(protocol: QuickProtocol, input: &str) -> Result<QuickConnect, QuickConnectError> {
    let input = input.trim();
    if input.is_empty() {
        return Err(QuickConnectError::Empty);
    }
    if input.contains("://") {
        return Err(QuickConnectError::InvalidHost);
    }

    let (host, port_text) = if let Some(rest) = input.strip_prefix('[') {
        let (host, after) = rest.split_once(']').ok_or(QuickConnectError::InvalidHost)?;
        host.parse::<Ipv6Addr>()
            .map_err(|_| QuickConnectError::InvalidHost)?;
        match after {
            "" => (host, None),
            after => (
                host,
                Some(
                    after
                        .strip_prefix(':')
                        .ok_or(QuickConnectError::InvalidHost)?,
                ),
            ),
        }
    } else {
        match input.split_once(':') {
            // Exactly one colon: `host:port`.
            Some((host, port)) if !port.contains(':') => (host, Some(port)),
            // Several colons and no brackets: an IPv6 address, which has no port.
            Some(_) => {
                input
                    .parse::<Ipv6Addr>()
                    .map_err(|_| QuickConnectError::InvalidHost)?;
                (input, None)
            }
            None => (input, None),
        }
    };

    if !host.contains(':') && !is_plain_host(host) {
        return Err(QuickConnectError::InvalidHost);
    }
    let port = match port_text {
        None => protocol.default_port(),
        Some(text) => match text.parse::<u16>() {
            Ok(port) if port != 0 => port,
            _ => return Err(QuickConnectError::InvalidPort),
        },
    };
    Ok(QuickConnect {
        protocol,
        host: host.to_owned(),
        port,
    })
}

/// A host name or IPv4 address as typed: not empty, not too long, and free of whitespace,
/// control characters and the separators of URLs and `user@host` entries.
fn is_plain_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= MAX_HOST_LEN
        && !host.chars().any(|c| {
            c.is_whitespace() || c.is_control() || matches!(c, '/' | '\\' | '@' | '[' | ']')
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok(protocol: QuickProtocol, input: &str) -> (String, u16) {
        let request = parse(protocol, input).expect("valid entry");
        assert_eq!(request.protocol, protocol);
        (request.host, request.port)
    }

    #[test]
    fn a_bare_host_gets_the_protocols_default_port() {
        assert_eq!(
            ok(QuickProtocol::Ssh, "core-sw-1"),
            ("core-sw-1".into(), 22)
        );
        assert_eq!(
            ok(QuickProtocol::Telnet, " 10.0.0.1 "),
            ("10.0.0.1".into(), 23)
        );
        assert_eq!(
            ok(QuickProtocol::Rdp, "win.example.com"),
            ("win.example.com".into(), 3389)
        );
        assert_eq!(ok(QuickProtocol::Vnc, "kvm"), ("kvm".into(), 5900));
    }

    #[test]
    fn an_explicit_port_wins() {
        assert_eq!(ok(QuickProtocol::Ssh, "host:2222"), ("host".into(), 2222));
        assert_eq!(
            ok(QuickProtocol::Ssh, "192.0.2.1:65535"),
            ("192.0.2.1".into(), 65535)
        );
    }

    #[test]
    fn ipv6_addresses_work_with_and_without_brackets() {
        assert_eq!(
            ok(QuickProtocol::Ssh, "2001:db8::1"),
            ("2001:db8::1".into(), 22)
        );
        assert_eq!(
            ok(QuickProtocol::Ssh, "[2001:db8::1]"),
            ("2001:db8::1".into(), 22)
        );
        assert_eq!(ok(QuickProtocol::Ssh, "[::1]:2222"), ("::1".into(), 2222));
    }

    #[test]
    fn empty_and_malformed_entries_are_refused_with_a_reason() {
        for (input, error) in [
            ("", QuickConnectError::Empty),
            ("   ", QuickConnectError::Empty),
            (":22", QuickConnectError::InvalidHost),
            ("host:", QuickConnectError::InvalidPort),
            ("host:0", QuickConnectError::InvalidPort),
            ("host:65536", QuickConnectError::InvalidPort),
            ("host:ssh", QuickConnectError::InvalidPort),
            ("two words", QuickConnectError::InvalidHost),
            ("user@host", QuickConnectError::InvalidHost),
            ("ssh://host", QuickConnectError::InvalidHost),
            ("[::1", QuickConnectError::InvalidHost),
            ("[::1]x", QuickConnectError::InvalidHost),
            ("[not-v6]:22", QuickConnectError::InvalidHost),
            ("a:b:c", QuickConnectError::InvalidHost),
            ("host\u{7}", QuickConnectError::InvalidHost),
        ] {
            assert_eq!(
                parse(QuickProtocol::Ssh, input),
                Err(error),
                "input {input:?}"
            );
        }
        assert_eq!(
            parse(QuickProtocol::Ssh, &"a".repeat(MAX_HOST_LEN + 1)),
            Err(QuickConnectError::InvalidHost)
        );
    }
}
