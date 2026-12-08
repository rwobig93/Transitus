//! The connect bar's ad hoc entry: a protocol and a `[user@]host[:port]` entry that starts a
//! connection without a saved profile.
//!
//! Accepted forms: `host`, `host:port`, `192.0.2.1:2222`, `[2001:db8::1]`, `[2001:db8::1]:2222`
//! and a bare IPv6 address (`2001:db8::1`, which has no port), each optionally led by `user@`.
//! The user runs to the last `@`, so `alice@corp.example@host` is the user `alice@corp.example`;
//! it is not empty and has no whitespace, control characters, `:` or `/`. Anything else,
//! including URLs, is refused rather than guessed at. Only the request is built here; making the
//! connection is the session integrations' job.
//!
//! A `protocol>` prefix ([`QuickProtocol::from_alias`]) names the protocol in the entry itself:
//! `rdp>host`, `ssh>user@host:2222`, `ftps>host`, `local>`. `>` never occurs in a host, so an
//! entry without one parses as before.
//!
//! The session keys of quick connects (terminal, RDP and VNC tabs) carry the same request as
//! `[user@]host:port` ([`key_address`], [`parse_key_address`]), so a restored tab reconnects
//! as the same user and a name remembered for one user is not offered to another.
//!
//! One entry is not a network address: bare `localhost` ([`is_local_shell_entry`]) means a
//! local shell, which the connect bar opens whichever protocol it shows while local shells are
//! allowed. `user@localhost`, `localhost:22`, `127.0.0.1` and `::1` keep their network meaning.

use std::fmt;
use std::net::Ipv6Addr;

use transitus_core::model::{FtpSecurity, ProtocolConfig};

use crate::session::spec::endpoint;
use crate::strings;

/// The longest host name DNS allows.
const MAX_HOST_LEN: usize = 253;
/// The longest user name accepted, in characters (as for a credential's username).
const MAX_USER_CHARS: usize = 256;

/// A protocol the connect bar offers: the network protocols that need only a host, and the
/// local shell, which the bar opens for bare `localhost` and the picker never lists.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum QuickProtocol {
    #[default]
    Ssh,
    Telnet,
    Rdp,
    Vnc,
    Sftp,
    Ftp,
    LocalShell,
}

impl QuickProtocol {
    /// The protocols the picker lists.
    pub const ALL: [QuickProtocol; 6] = [
        Self::Ssh,
        Self::Telnet,
        Self::Rdp,
        Self::Vnc,
        Self::Sftp,
        Self::Ftp,
    ];

    /// The port used when the entry has none; a local shell never dials one.
    pub const fn default_port(self) -> u16 {
        match self {
            Self::LocalShell => 0,
            Self::Ssh | Self::Sftp => 22,
            Self::Telnet => 23,
            Self::Rdp => 3389,
            Self::Vnc => 5900,
            Self::Ftp => FtpSecurity::ExplicitTls.default_port(),
        }
    }

    /// The name the protocol has in the tab keys saved layouts hold: a terminal tab's quick key
    /// is `quick:<name>:...`, an RDP or VNC tab's key starts with `<name>:`.
    pub const fn key_name(self) -> &'static str {
        match self {
            Self::Ssh => "ssh",
            Self::Telnet => "telnet",
            Self::Rdp => "rdp",
            Self::Vnc => "vnc",
            Self::Sftp => "sftp",
            Self::Ftp => "ftp",
            Self::LocalShell => "local",
        }
    }

    /// The protocol a `protocol>` prefix names, in any letter case: a key name, or `ftps`, which
    /// is FTP too (quick FTP connects with explicit TLS unless the default FTP profile says
    /// otherwise).
    pub fn from_alias(alias: &str) -> Option<Self> {
        let alias = alias.to_ascii_lowercase();
        match alias.as_str() {
            "ftps" => Some(Self::Ftp),
            name => Self::from_key_name(name),
        }
    }

    /// The protocol named by the text before the first `>` of a partly typed entry; `None`
    /// without a `>` or when the text names no protocol.
    pub fn from_prefix(input: &str) -> Option<Self> {
        let (alias, _) = input.split_once('>')?;
        Self::from_alias(alias.trim())
    }

    /// The protocol whose [`key_name`](Self::key_name) is `name`.
    pub fn from_key_name(name: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .chain([Self::LocalShell])
            .find(|protocol| protocol.key_name() == name)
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
    /// The user typed before `@`: the SSH login, and the name the RDP and VNC sign-ins start
    /// with. Telnet devices ask for their login in the terminal.
    pub username: Option<String>,
    /// The host name or address; an IPv6 address has no brackets.
    pub host: String,
    pub port: u16,
    /// Whether the entry named the port. Without one, `port` is the protocol's standard port and
    /// a terminal or file connect dials the port of the protocol's default profile instead; a
    /// restored session key always names the port it connected to.
    pub port_typed: bool,
}

impl QuickConnect {
    /// The request for a shell on this computer. Its session key carries no address, so it
    /// reads back as this same value.
    pub fn local_shell() -> Self {
        Self {
            protocol: QuickProtocol::LocalShell,
            username: None,
            host: ProtocolConfig::LOCAL_SHELL_TARGET.to_owned(),
            port: QuickProtocol::LocalShell.default_port(),
            port_typed: true,
        }
    }

    /// The tab title: `user@host:port` or `host:port`; a local shell is named `localhost`.
    pub fn title(&self) -> String {
        if self.protocol == QuickProtocol::LocalShell {
            return self.host.clone();
        }
        match &self.username {
            Some(user) => format!("{user}@{}", endpoint(&self.host, self.port)),
            None => endpoint(&self.host, self.port),
        }
    }
}

/// Whether the whole entry is bare `localhost` (trimmed, any letter case): the one entry that
/// opens a local shell.
pub fn is_local_shell_entry(input: &str) -> bool {
    ProtocolConfig::is_local_shell_target(input)
}

/// Why an entry is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuickConnectError {
    Empty,
    InvalidUser,
    InvalidHost,
    InvalidPort,
    /// The text before `>` names no protocol.
    UnknownProtocol,
    /// `local>` while the administrator forbids local shells; the connect bar reports it, the
    /// parser does not know the policy.
    LocalShellsOff,
}

/// Turns the bar's text into a request. A `protocol>` prefix wins over `protocol`.
pub fn parse(protocol: QuickProtocol, input: &str) -> Result<QuickConnect, QuickConnectError> {
    let input = input.trim();
    if input.is_empty() {
        return Err(QuickConnectError::Empty);
    }
    if input.contains("://") {
        return Err(QuickConnectError::InvalidHost);
    }
    match input.split_once('>') {
        Some((_, target)) => parse_prefixed(input, target.trim()),
        None => parse_target(protocol, input),
    }
}

/// The entry `input`, whose prefix is followed by `target`.
fn parse_prefixed(input: &str, target: &str) -> Result<QuickConnect, QuickConnectError> {
    let protocol = QuickProtocol::from_prefix(input).ok_or(QuickConnectError::UnknownProtocol)?;
    if target.contains('>') {
        return Err(QuickConnectError::InvalidHost);
    }
    if protocol == QuickProtocol::LocalShell {
        return if target.is_empty() || is_local_shell_entry(target) {
            Ok(QuickConnect::local_shell())
        } else {
            Err(QuickConnectError::InvalidHost)
        };
    }
    if target.is_empty() {
        return Err(QuickConnectError::Empty);
    }
    parse_target(protocol, target)
}

/// The entry `[user@]host[:port]` over `protocol`; `input` is trimmed and not empty.
fn parse_target(protocol: QuickProtocol, input: &str) -> Result<QuickConnect, QuickConnectError> {
    let (username, address) = match input.rsplit_once('@') {
        Some((user, _)) if !is_valid_user(user) => return Err(QuickConnectError::InvalidUser),
        Some((user, address)) => (Some(user.to_owned()), address),
        None => (None, input),
    };

    let (host, port_text) = if let Some(rest) = address.strip_prefix('[') {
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
        match address.split_once(':') {
            // Exactly one colon: `host:port`.
            Some((host, port)) if !port.contains(':') => (host, Some(port)),
            // Several colons and no brackets: an IPv6 address, which has no port.
            Some(_) => {
                address
                    .parse::<Ipv6Addr>()
                    .map_err(|_| QuickConnectError::InvalidHost)?;
                (address, None)
            }
            None => (address, None),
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
        username,
        host: host.to_owned(),
        port,
        port_typed: port_text.is_some(),
    })
}

/// A host name or IPv4 address as typed: not empty, not too long, and free of whitespace,
/// control characters, the separators of URLs and `user@host` entries and the `*` and `?` of
/// search patterns.
fn is_plain_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= MAX_HOST_LEN
        && !host.chars().any(|c| {
            c.is_whitespace()
                || c.is_control()
                || matches!(c, '/' | '\\' | '@' | '[' | ']' | '*' | '?')
        })
}

/// A user name as typed before `@`: not empty, not too long, no whitespace, control
/// characters, `:` or `/`. `DOMAIN\user` and `user@domain` stay possible for RDP sign-ins.
fn is_valid_user(user: &str) -> bool {
    !user.is_empty()
        && user.chars().count() <= MAX_USER_CHARS
        && !user
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || matches!(c, ':' | '/'))
}

/// `[user@]host:port` as the session keys of quick connects write it: the host unbracketed,
/// since the port always follows the last `:`.
pub fn key_address(username: Option<&str>, host: &str, port: u16) -> String {
    match username {
        Some(user) => format!("{user}@{host}:{port}"),
        None => format!("{host}:{port}"),
    }
}

/// Reads [`key_address`] back as `(username, host, port)`; `None` for a missing or zero port,
/// an empty host or a user the entry would refuse. A key without a user (all keys written
/// before users were accepted) reads as `None` for it.
pub fn parse_key_address(text: &str) -> Option<(Option<String>, String, u16)> {
    let (rest, port) = text.rsplit_once(':')?;
    let port = port.parse::<u16>().ok().filter(|port| *port != 0)?;
    let (username, host) = match rest.rsplit_once('@') {
        Some((user, host)) if is_valid_user(user) => (Some(user.to_owned()), host),
        Some(_) => return None,
        None => (None, rest),
    };
    (!host.is_empty()).then(|| (username, host.to_owned(), port))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok(protocol: QuickProtocol, input: &str) -> (String, u16) {
        let request = parse(protocol, input).expect("valid entry");
        assert_eq!(request.protocol, protocol);
        assert_eq!(request.username, None, "{input}");
        (request.host, request.port)
    }

    fn with_user(input: &str) -> (Option<String>, String, u16) {
        let request = parse(QuickProtocol::Ssh, input).expect("valid entry");
        (request.username, request.host, request.port)
    }

    /// The protocol, user, host, port and whether the port was typed of a parsed entry.
    fn parsed(
        protocol: QuickProtocol,
        input: &str,
    ) -> (QuickProtocol, Option<String>, String, u16, bool) {
        let request = parse(protocol, input).unwrap_or_else(|error| panic!("{input}: {error:?}"));
        (
            request.protocol,
            request.username,
            request.host,
            request.port,
            request.port_typed,
        )
    }

    #[test]
    fn a_protocol_prefix_picks_the_protocol_whatever_the_picker_shows() {
        use QuickProtocol::{Ftp, Rdp, Sftp, Ssh, Telnet, Vnc};

        let host =
            |protocol, name: &str, port, typed| (protocol, None, name.to_owned(), port, typed);
        for (input, expected) in [
            ("rdp>host", host(Rdp, "host", 3389, false)),
            ("RDP>Host", host(Rdp, "Host", 3389, false)),
            ("Rdp > host", host(Rdp, "host", 3389, false)),
            (
                "ssh>user@host:2222",
                (Ssh, Some("user".to_owned()), "host".to_owned(), 2222, true),
            ),
            ("vnc>host:5901", host(Vnc, "host", 5901, true)),
            ("telnet>10.0.0.1", host(Telnet, "10.0.0.1", 23, false)),
            ("sftp>h", host(Sftp, "h", 22, false)),
            ("ftp>h", host(Ftp, "h", 21, false)),
            ("ftps>h", host(Ftp, "h", 21, false)),
            ("ssh>[::1]:22", host(Ssh, "::1", 22, true)),
            ("ssh>2001:db8::1", host(Ssh, "2001:db8::1", 22, false)),
        ] {
            // The prefix wins over the picker.
            for picker in [Ssh, Rdp, Ftp] {
                assert_eq!(parsed(picker, input), expected, "{input:?} over {picker:?}");
            }
        }
    }

    #[test]
    fn local_with_no_target_or_localhost_is_the_local_shell() {
        for input in ["local>", "LOCAL>", "local>localhost", "local> LocalHost "] {
            assert_eq!(
                parse(QuickProtocol::Rdp, input),
                Ok(QuickConnect::local_shell()),
                "{input:?}"
            );
        }
        for input in ["local>host", "local>a>b"] {
            assert_eq!(
                parse(QuickProtocol::Ssh, input),
                Err(QuickConnectError::InvalidHost),
                "{input:?}"
            );
        }
    }

    #[test]
    fn entries_without_a_prefix_parse_as_before() {
        for (input, host, port) in [
            ("host:22", "host", 22),
            ("[::1]:22", "::1", 22),
            ("2001:db8::1", "2001:db8::1", 22),
        ] {
            assert_eq!(parsed(QuickProtocol::Ssh, input).2, host, "{input:?}");
            assert_eq!(parsed(QuickProtocol::Ssh, input).3, port, "{input:?}");
        }
        assert_eq!(
            parse(QuickProtocol::Ssh, r"C:\x"),
            Err(QuickConnectError::InvalidPort)
        );
    }

    #[test]
    fn a_bad_prefix_or_target_is_refused_and_urls_stay_refused() {
        for (input, error) in [
            ("foo>h", QuickConnectError::UnknownProtocol),
            (">h", QuickConnectError::UnknownProtocol),
            ("ssh://h", QuickConnectError::InvalidHost),
            ("rdp>ssh://h", QuickConnectError::InvalidHost),
            ("ssh>", QuickConnectError::Empty),
            ("ssh>  ", QuickConnectError::Empty),
            ("ssh>a>b", QuickConnectError::InvalidHost),
            ("ssh>host:0", QuickConnectError::InvalidPort),
            ("ssh>al ice@host", QuickConnectError::InvalidUser),
        ] {
            assert_eq!(parse(QuickProtocol::Telnet, input), Err(error), "{input:?}");
        }
    }

    #[test]
    fn from_prefix_reads_the_text_before_the_first_arrow() {
        assert_eq!(QuickProtocol::from_prefix("rdp>"), Some(QuickProtocol::Rdp));
        assert_eq!(
            QuickProtocol::from_prefix(" RDP >h>x"),
            Some(QuickProtocol::Rdp)
        );
        assert_eq!(
            QuickProtocol::from_prefix("local>"),
            Some(QuickProtocol::LocalShell)
        );
        assert_eq!(QuickProtocol::from_prefix("foo>h"), None);
        assert_eq!(QuickProtocol::from_prefix("rdp"), None);
        assert_eq!(QuickProtocol::from_prefix(">h"), None);
    }

    #[test]
    fn every_key_name_and_ftps_is_a_prefix_alias() {
        for protocol in QuickProtocol::ALL
            .into_iter()
            .chain([QuickProtocol::LocalShell])
        {
            assert_eq!(
                QuickProtocol::from_alias(protocol.key_name()),
                Some(protocol)
            );
        }
        assert_eq!(QuickProtocol::from_alias("FTPS"), Some(QuickProtocol::Ftp));
        assert_eq!(QuickProtocol::from_alias(""), None);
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
        assert_eq!(ok(QuickProtocol::Sftp, "files"), ("files".into(), 22));
        assert_eq!(ok(QuickProtocol::Ftp, "files"), ("files".into(), 21));
    }

    #[test]
    fn the_request_says_whether_the_port_was_typed() {
        let typed = |input: &str| parse(QuickProtocol::Ssh, input).expect("valid").port_typed;
        for input in ["host", "alice@host", "2001:db8::1", "[2001:db8::1]"] {
            assert!(!typed(input), "{input}");
        }
        for input in ["host:22", "alice@host:2222", "[::1]:22"] {
            assert!(typed(input), "{input}");
        }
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
    fn a_user_before_the_last_at_sign_is_kept() {
        let user = |name: &str| Some(name.to_owned());
        assert_eq!(
            with_user("alice@db.example"),
            (user("alice"), "db.example".into(), 22)
        );
        assert_eq!(
            with_user("alice@db.example:2222"),
            (user("alice"), "db.example".into(), 2222)
        );
        assert_eq!(with_user("root@[::1]:22"), (user("root"), "::1".into(), 22));
        assert_eq!(
            with_user("bob@2001:db8::1"),
            (user("bob"), "2001:db8::1".into(), 22)
        );
        assert_eq!(with_user("a@b@c"), (user("a@b"), "c".into(), 22));
        assert_eq!(
            with_user(r"CORP\alice@win"),
            (user(r"CORP\alice"), "win".into(), 22)
        );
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
            ("ssh://host", QuickConnectError::InvalidHost),
            ("ssh://user@host", QuickConnectError::InvalidHost),
            ("[::1", QuickConnectError::InvalidHost),
            ("[::1]x", QuickConnectError::InvalidHost),
            ("[not-v6]:22", QuickConnectError::InvalidHost),
            ("a:b:c", QuickConnectError::InvalidHost),
            ("host\u{7}", QuickConnectError::InvalidHost),
            ("@host", QuickConnectError::InvalidUser),
            ("al ice@host", QuickConnectError::InvalidUser),
            ("al:ice@host", QuickConnectError::InvalidUser),
            ("al/ice@host", QuickConnectError::InvalidUser),
            ("al\u{0}ice@host", QuickConnectError::InvalidUser),
            ("alice@", QuickConnectError::InvalidHost),
            ("alice@:22", QuickConnectError::InvalidHost),
            ("alice@host:0", QuickConnectError::InvalidPort),
            ("alice@[::1", QuickConnectError::InvalidHost),
            ("alice@two words", QuickConnectError::InvalidHost),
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
        let long_user = format!("{}@host", "u".repeat(MAX_USER_CHARS + 1));
        assert_eq!(
            parse(QuickProtocol::Ssh, &long_user),
            Err(QuickConnectError::InvalidUser)
        );
    }

    #[test]
    fn the_title_names_the_user_when_there_is_one() {
        let mut request = parse(QuickProtocol::Ssh, "alice@[::1]:2222").expect("valid");
        assert_eq!(request.title(), "alice@[::1]:2222");
        request.username = None;
        assert_eq!(request.title(), "[::1]:2222");
    }

    #[test]
    fn only_bare_localhost_is_a_local_shell_entry() {
        for input in ["localhost", " LocalHost ", "LOCALHOST"] {
            assert!(is_local_shell_entry(input), "{input:?}");
        }
        for input in [
            "user@localhost",
            "localhost:22",
            "127.0.0.1",
            "[::1]",
            "::1",
            "localhost.",
            "",
        ] {
            assert!(!is_local_shell_entry(input), "{input:?}");
        }
    }

    #[test]
    fn a_local_shell_request_is_titled_localhost_and_is_not_in_the_picker() {
        let request = QuickConnect::local_shell();
        assert_eq!(request.title(), "localhost");
        assert_eq!(QuickProtocol::LocalShell.default_port(), 0);
        assert!(!QuickProtocol::ALL.contains(&QuickProtocol::LocalShell));
    }

    #[test]
    fn key_addresses_round_trip_and_old_ones_still_read() {
        for (user, host) in [
            (None, "router"),
            (Some("alice"), "db.example"),
            (Some("a@b"), "fe80::1"),
        ] {
            let text = key_address(user, host, 2222);
            assert_eq!(
                parse_key_address(&text),
                Some((user.map(str::to_owned), host.to_owned(), 2222)),
                "{text}"
            );
        }
        assert_eq!(
            parse_key_address("fe80::1:22"),
            Some((None, "fe80::1".into(), 22))
        );
        for bad in [
            "host",
            "host:0",
            ":22",
            "@host:22",
            "a b@host:22",
            "user@:22",
        ] {
            assert_eq!(parse_key_address(bad), None, "{bad}");
        }
    }
}
