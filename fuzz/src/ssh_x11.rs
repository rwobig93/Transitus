//! `ssh_x11` target: the untrusted pieces of X11 forwarding, through `transitus_ssh::x11` (X11 forwarding,
//! compiled in as [`crate::x11`]): the connection setup request a remote X client sends over a
//! forwarded channel, the `Xauthority` file and the `DISPLAY` string.
//!
//! Input layout: byte 0 selects the mode (modulo 4), the rest is the payload.
//!
//! | mode | payload | checks |
//! |------|---------|--------|
//! | 0 | the client's bytes | `parse_setup_request`: `NeedMore` above the input and within 396 bytes, `Complete` within the limits, the request alone parses the same, following `NeedMore` converges, `rewrite` re-parses to the cookie it was given |
//! | 1 | an `Xauthority` file | `parse_xauthority`: at most 1024 entries inside the field limits; `find_cookie` only returns `MIT-MAGIC-COOKIE-1` data |
//! | 2 | 1 flag byte (Unix sockets) + a `DISPLAY` value | `parse_display`: a TCP port is never 0, hosts use the allowed characters, a Unix path stays below the socket directory |
//! | 3 | two cookies split at the first byte's value | `cookies_match` is plain equality |
//!
//! A failed assertion is a defect in `transitus-ssh/src/x11/`, never in the harness. Seeds in
//! `fuzz/corpus/ssh_x11/` come from `seeds_protocols.rs`.

use crate::x11::display::{
    X_UNIX_SOCKET_DIR, X11Endpoint, find_cookie, parse_display, parse_xauthority,
};
use crate::x11::proto::{
    MAX_AUTH_DATA_LEN, MAX_AUTH_NAME_LEN, MAX_SETUP_LEN, MIT_MAGIC_COOKIE, SETUP_HEADER_LEN,
    SetupParse, cookies_match, parse_setup_request,
};

/// Runs one fuzz input.
pub fn run(data: &[u8]) {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    match mode % 4 {
        0 => check_setup(rest),
        1 => check_xauthority(rest),
        2 => check_display(rest),
        _ => check_cookies(rest),
    }
}

fn check_setup(input: &[u8]) {
    let parsed = parse_setup_request(input);
    match &parsed {
        Ok(SetupParse::NeedMore(total)) => {
            assert!(
                *total > input.len() && *total <= MAX_SETUP_LEN,
                "NeedMore({total}) for {} bytes",
                input.len()
            );
        }
        Ok(SetupParse::Complete(request)) => {
            assert!(
                request.consumed >= SETUP_HEADER_LEN
                    && request.consumed <= input.len()
                    && request.consumed <= MAX_SETUP_LEN
                    && request.consumed % 4 == 0,
                "consumed {} of {} bytes",
                request.consumed,
                input.len()
            );
            assert!(request.auth_name.len() <= MAX_AUTH_NAME_LEN);
            assert!(request.auth_data.len() <= MAX_AUTH_DATA_LEN);
            assert_eq!(
                parse_setup_request(&input[..request.consumed]).unwrap(),
                SetupParse::Complete(request.clone())
            );
            // One byte less is not enough.
            assert!(matches!(
                parse_setup_request(&input[..request.consumed - 1]),
                Ok(SetupParse::NeedMore(total)) if total == request.consumed
            ));

            // Rewriting to a cookie and to nothing gives requests that parse back.
            let cookie = [0x5a; 16];
            for replacement in [Some(&cookie[..]), None] {
                let rewritten = request.rewrite(replacement);
                let Ok(SetupParse::Complete(again)) = parse_setup_request(&rewritten) else {
                    panic!("a rewritten request does not parse");
                };
                assert_eq!(again.byte_order, request.byte_order);
                assert_eq!(again.protocol_major, request.protocol_major);
                assert_eq!(again.protocol_minor, request.protocol_minor);
                assert_eq!(again.consumed, rewritten.len());
                match replacement {
                    Some(cookie) => {
                        assert_eq!(again.auth_name, MIT_MAGIC_COOKIE);
                        assert_eq!(again.auth_data, cookie);
                    }
                    None => assert!(again.auth_name.is_empty() && again.auth_data.is_empty()),
                }
            }
        }
        Err(err) => {
            let text = err.to_string();
            assert!(!text.contains(char::is_control), "{text:?}");
        }
    }

    // Following `NeedMore` (what `read_setup_request` does) ends where parsing everything does.
    let mut given = 0;
    for _ in 0..=MAX_SETUP_LEN {
        match parse_setup_request(&input[..given]) {
            Ok(SetupParse::NeedMore(total)) => {
                assert!(total > given && total <= MAX_SETUP_LEN);
                if total > input.len() {
                    assert!(
                        !matches!(parsed, Ok(SetupParse::Complete(_))),
                        "a complete request was asked for more bytes than it has"
                    );
                    return;
                }
                given = total;
            }
            Ok(SetupParse::Complete(request)) => {
                assert!(matches!(&parsed, Ok(SetupParse::Complete(whole)) if *whole == request));
                return;
            }
            Err(_) => {
                assert!(
                    parsed.is_err(),
                    "the incremental parse failed, the whole did not"
                );
                return;
            }
        }
    }
    panic!("NeedMore does not converge");
}

fn check_xauthority(bytes: &[u8]) {
    let entries = parse_xauthority(bytes);
    assert!(entries.len() <= 1024);
    // Every record is at least a family and four empty fields (10 bytes), so the count is
    // bounded by the input.
    assert!(entries.len() * 10 <= bytes.len().max(10));
    for entry in &entries {
        assert!(entry.address.len() <= 255);
        assert!(entry.number.len() <= 16);
        assert!(entry.name.len() <= 64);
        assert!(entry.data.len() <= MAX_AUTH_DATA_LEN);
    }
    for number in [0, 1, 10, u32::MAX] {
        for hostname in [None, Some("host"), Some("")] {
            if let Some(cookie) = find_cookie(&entries, number, hostname) {
                assert!(
                    !cookie.is_empty()
                        && cookie.len() <= MAX_AUTH_DATA_LEN
                        && entries
                            .iter()
                            .any(|e| e.name == MIT_MAGIC_COOKIE && e.data == cookie),
                    "a cookie that no MIT-MAGIC-COOKIE-1 entry holds"
                );
            }
        }
    }
}

fn check_display(payload: &[u8]) {
    let Some((&flag, value)) = payload.split_first() else {
        return;
    };
    let value = String::from_utf8_lossy(value);
    let unix_sockets = flag & 1 != 0;
    let Ok(parsed) = parse_display(&value, unix_sockets) else {
        return;
    };
    match &parsed.endpoint {
        X11Endpoint::Tcp { host, port } => {
            assert_ne!(*port, 0);
            assert!(
                !host.is_empty()
                    && host.len() <= 253
                    && host
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric()
                            || matches!(c, '.' | '-' | '_' | ':' | '%')),
                "unsafe host {host:?}"
            );
            if let Some(number) = parsed.display_number {
                assert_eq!(u32::from(*port), 6000 + number);
            }
        }
        X11Endpoint::Unix(path) => {
            assert!(unix_sockets, "a Unix endpoint without Unix sockets");
            assert!(path.starts_with(X_UNIX_SOCKET_DIR));
            assert_eq!(path.components().count(), 4, "{path:?}");
            assert!(parsed.display_number.is_some());
        }
    }
    assert!(!parsed.endpoint.to_string().contains(char::is_control));
}

fn check_cookies(payload: &[u8]) {
    let Some((&split, rest)) = payload.split_first() else {
        return;
    };
    let split = usize::from(split).min(rest.len());
    let (expected, actual) = rest.split_at(split);
    assert_eq!(cookies_match(expected, actual), expected == actual);
    assert!(cookies_match(expected, expected));
}
