//! `ssh_proxy` target: what a hostile proxy can answer and what a hostile target name can make
//! the client send, through `transitus_ssh::proxy` (5-4, compiled in as [`crate::proxy`]): the
//! HTTP CONNECT response head parser, the SOCKS5 method / authentication / CONNECT reply
//! parsers, the SOCKS4 reply parser and the three request builders.
//!
//! Input layout: byte 0 selects the mode (modulo 8), the rest is the payload.
//!
//! | mode | payload | checks |
//! |------|---------|--------|
//! | 0 | response bytes | `parse_http_connect_response`: head within 8 KiB, bounded reason and schemes, shorter prefixes of a complete head are incomplete |
//! | 1 | 1 flag byte (credentials offered) + 2 bytes | `parse_socks5_method_selection` |
//! | 2 | 2 bytes | `parse_socks5_auth_reply` |
//! | 3 | reply bytes | `parse_socks5_reply`: totals at most 262 and above the input, a complete reply fits the input, prefixes agree |
//! | 4 | 8 bytes | `parse_socks4_reply` |
//! | 5 | 1 byte (credentials) + 2 bytes port + target host | `http_connect_request`: exactly one request line, one `Host`, optional `Proxy-Authorization`, nothing injected |
//! | 6 | 2 bytes port + target host | `socks5_connect_request`: length matches the address type, names limited to `[A-Za-z0-9._-]` |
//! | 7 | 1 flag byte (SOCKS4a) + 2 bytes port + target host + NUL + user id | `socks4_connect_request` |
//!
//! Every error text must be free of control characters (proxy-supplied text is shown to the
//! user). A failed assertion is a defect in `transitus-ssh/src/proxy.rs`, never in the harness.
//! Seeds in `fuzz/corpus/ssh_proxy/` come from `seeds_protocols.rs`.

use transitus_core::logging::Secret;

use crate::proxy::{
    HttpParse, MAX_HOST_LEN, MAX_HTTP_HEADERS, MAX_HTTP_RESPONSE_HEAD, ProxyCredentials,
    ProxyError, Socks5Parse, SocksBound, http_connect_request, parse_http_connect_response,
    parse_socks4_reply, parse_socks5_auth_reply, parse_socks5_method_selection, parse_socks5_reply,
    socks4_connect_request, socks5_connect_request,
};

/// Longest SOCKS5 CONNECT reply (`4 + 1 + 255 + 2`).
const MAX_SOCKS5_REPLY: usize = 262;

/// Runs one fuzz input.
pub fn run(data: &[u8]) {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    match mode % 8 {
        0 => check_http_response(rest),
        1 => {
            if let Some((&flag, reply)) = rest.split_first() {
                assert_error_text(parse_socks5_method_selection(reply, flag & 1 != 0));
            }
        }
        2 => assert_error_text(parse_socks5_auth_reply(rest)),
        3 => check_socks5_reply(rest),
        4 => assert_error_text(parse_socks4_reply(rest)),
        5 => check_http_request(rest),
        6 => check_socks5_request(rest),
        _ => check_socks4_request(rest),
    }
}

/// Error texts reach the UI, so they must not carry control characters whatever the proxy sent.
fn assert_error_text<T>(result: Result<T, ProxyError>) {
    if let Err(err) = result {
        let text = err.to_string();
        assert!(
            !text.contains(char::is_control),
            "error text carries a control character: {text:?}"
        );
    }
}

fn check_http_response(buf: &[u8]) {
    let parsed = parse_http_connect_response(buf);
    match &parsed {
        Ok(HttpParse::Incomplete) => {
            assert!(
                buf.len() < MAX_HTTP_RESPONSE_HEAD,
                "incomplete past the head limit"
            );
        }
        Ok(HttpParse::Complete(response)) => {
            assert!((100..=599).contains(&response.status));
            assert!(
                response.head_len >= 2
                    && response.head_len <= buf.len()
                    && response.head_len <= MAX_HTTP_RESPONSE_HEAD,
                "head length {} outside the buffer",
                response.head_len
            );
            assert!(response.auth_schemes.len() <= 8);
            for scheme in &response.auth_schemes {
                assert!(!scheme.is_empty() && scheme.len() <= 32);
            }
            assert!(
                response.reason.chars().count() <= 128 + 3
                    && response
                        .reason
                        .chars()
                        .all(|c| c == ' ' || c.is_ascii_graphic()),
                "unsanitized reason {:?}",
                response.reason
            );
            // At most a status line, 64 headers and the blank line.
            let head = &buf[..response.head_len];
            assert!(head.iter().filter(|&&b| b == b'\n').count() <= MAX_HTTP_HEADERS + 2);
            // The head alone parses the same; anything shorter is still incomplete.
            assert_eq!(
                parse_http_connect_response(head).ok(),
                parsed.as_ref().ok().cloned()
            );
            for cut in [1, response.head_len / 2, response.head_len - 1] {
                assert!(
                    matches!(
                        parse_http_connect_response(&buf[..cut]),
                        Ok(HttpParse::Incomplete)
                    ),
                    "a prefix of a complete head was not incomplete"
                );
            }
        }
        Err(_) => {}
    }
    assert_error_text(parsed);
}

fn check_socks5_reply(buf: &[u8]) {
    let parsed = parse_socks5_reply(buf);
    match &parsed {
        Ok(Socks5Parse::Incomplete { total }) => {
            assert!(
                *total > buf.len() && *total <= MAX_SOCKS5_REPLY,
                "total {total} for {} bytes",
                buf.len()
            );
        }
        Ok(Socks5Parse::Complete { bound, len }) => {
            assert!(*len >= 8 && *len <= buf.len() && *len <= MAX_SOCKS5_REPLY);
            if let SocksBound::Name(name, _) = bound {
                assert!(
                    name.chars().count() <= MAX_HOST_LEN + 3
                        && name.chars().all(|c| c == ' ' || c.is_ascii_graphic()),
                    "unsanitized bound name {name:?}"
                );
            }
            assert_eq!(
                parse_socks5_reply(&buf[..*len]).ok(),
                parsed.as_ref().ok().cloned()
            );
            assert!(
                matches!(
                    parse_socks5_reply(&buf[..*len - 1]),
                    Ok(Socks5Parse::Incomplete { total }) if total == *len
                ) || *len - 1 < 5,
                "a prefix of a complete reply disagrees about its length"
            );
        }
        Err(_) => {}
    }
    assert_error_text(parsed);
}

/// Credentials from a flag byte: bit 0 = present; the username and password are fixed names
/// that exercise the validation (the free-form input goes into the target).
fn credentials(flag: u8) -> Option<ProxyCredentials> {
    match flag % 4 {
        0 => None,
        1 => Some(ProxyCredentials::new(
            "user",
            Secret::new("pass".to_owned()),
        )),
        2 => Some(ProxyCredentials::new(
            "us:er",
            Secret::new("p\r\nass".to_owned()),
        )),
        _ => Some(ProxyCredentials::new(
            "u".repeat(300),
            Secret::new("p".repeat(300)),
        )),
    }
}

fn host_and_port(payload: &[u8]) -> Option<(String, u16, &[u8])> {
    let (port, rest) = payload.split_first_chunk::<2>()?;
    // The host is everything up to a NUL, so mode 7 can append a user id.
    let end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
    Some((
        String::from_utf8_lossy(&rest[..end]).into_owned(),
        u16::from_be_bytes(*port),
        &rest[end..],
    ))
}

fn check_http_request(payload: &[u8]) {
    let Some((&flag, payload)) = payload.split_first() else {
        return;
    };
    let Some((host, port, _)) = host_and_port(payload) else {
        return;
    };
    let credentials = credentials(flag);
    let result = http_connect_request(&host, port, credentials.as_ref());
    let request = match result {
        Ok(request) => request,
        Err(err) => {
            assert_error_text::<()>(Err(err));
            return;
        }
    };
    let text = std::str::from_utf8(&request).expect("a request is ASCII");
    assert!(text.ends_with("\r\n\r\n"));
    assert!(text.is_ascii());
    // Every CR and LF belongs to a CRLF that ends a line; nothing in a name or credential
    // could add a header or a second request.
    assert_eq!(text.matches('\r').count(), text.matches('\n').count());
    assert_eq!(text.matches("\r\n").count(), text.matches('\n').count());
    let lines: Vec<&str> = text.trim_end_matches("\r\n").split("\r\n").collect();
    assert_eq!(
        lines.len(),
        2 + usize::from(credentials.is_some()),
        "{text:?}"
    );
    assert!(lines[0].starts_with("CONNECT ") && lines[0].ends_with(" HTTP/1.1"));
    assert!(lines[1].starts_with("Host: "));
    assert_eq!(
        lines[0]["CONNECT ".len()..lines[0].len() - " HTTP/1.1".len()],
        lines[1]["Host: ".len()..]
    );
    assert!(!lines[0].contains(char::is_control));
    if credentials.is_some() {
        assert!(lines[2].starts_with("Proxy-Authorization: Basic "));
    }
}

fn check_socks5_request(payload: &[u8]) {
    let Some((host, port, _)) = host_and_port(payload) else {
        return;
    };
    let request = match socks5_connect_request(&host, port) {
        Ok(request) => request,
        Err(err) => {
            assert_error_text::<()>(Err(err));
            return;
        }
    };
    assert_eq!(request[..3], [5, 1, 0]);
    assert_eq!(request[request.len() - 2..], port.to_be_bytes());
    assert_ne!(port, 0);
    match request[3] {
        1 => assert_eq!(request.len(), 4 + 4 + 2),
        4 => assert_eq!(request.len(), 4 + 16 + 2),
        3 => {
            let len = usize::from(request[4]);
            assert_eq!(request.len(), 5 + len + 2);
            assert!((1..=MAX_HOST_LEN).contains(&len));
            assert!(
                request[5..5 + len]
                    .iter()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_')),
                "an unvalidated host name left the client"
            );
        }
        other => panic!("address type {other}"),
    }
}

fn check_socks4_request(payload: &[u8]) {
    let Some((&flag, payload)) = payload.split_first() else {
        return;
    };
    let Some((host, port, rest)) = host_and_port(payload) else {
        return;
    };
    let user = String::from_utf8_lossy(rest.strip_prefix(&[0]).unwrap_or(rest)).into_owned();
    let socks4a = flag & 1 != 0;
    let request = match socks4_connect_request(socks4a, &host, port, &user) {
        Ok(request) => request,
        Err(err) => {
            assert_error_text::<()>(Err(err));
            return;
        }
    };
    assert_eq!(request[..2], [4, 1]);
    assert_eq!(request[2..4], port.to_be_bytes());
    assert_ne!(port, 0);
    // user id, NUL, then (SOCKS4a with a name) the name and a NUL: exactly the NULs the
    // protocol has, so no field can swallow the next.
    let tail = &request[8..];
    let nuls = tail.iter().filter(|&&b| b == 0).count();
    // A name follows only for a SOCKS4a host name (an IPv4 literal is sent as its address).
    let named = host.parse::<std::net::Ipv4Addr>().is_err();
    assert!(tail.ends_with(&[0]));
    assert_eq!(nuls, if named { 2 } else { 1 }, "{request:?}");
    // 0.0.0.1-0.0.0.255 would read as a SOCKS4a name trigger, so a literal never carries it.
    if !named {
        assert!(request[4..7] != [0, 0, 0] || request[7] == 0, "{request:?}");
    }
    assert!(user.len() <= MAX_HOST_LEN);
}
