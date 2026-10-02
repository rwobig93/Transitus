//! `ssh_socks` target: bytes a local SOCKS5 client (anything on the machine that can reach a
//! dynamic forward's listener) might send, through `transitus_ssh::forward::socks::parse`
//! (5-5, compiled in as [`crate::forward::socks`]).
//!
//! Input layout: byte 0 selects the stage (modulo 3: greeting, RFC 1929 username/password,
//! CONNECT request), the rest is what the client sent. Invariants asserted (a failure is a
//! defect in `transitus-ssh/src/forward/socks.rs`, never in the harness):
//!
//! - nothing panics; every error text is free of control characters;
//! - `Need(n)` always exceeds the bytes given and never exceeds 513, `Done` consumes at least one
//!   byte and at most the bytes given (and 513), so the driver never buffers or consumes more
//!   than one message;
//! - feeding only what `Need` asks for, one request at a time, ends in the same message as
//!   parsing everything at once, and never asks for more than that message's length;
//! - a request never carries port 0 or a domain with control or whitespace characters.
//!
//! Seeds in `fuzz/corpus/ssh_socks/` come from `seeds_protocols.rs`.

use crate::forward::socks::{
    MAX_MESSAGE_LEN, Parsed, SocksError, SocksHost, SocksMessage, SocksStage, parse,
};

/// Runs one fuzz input.
pub fn run(data: &[u8]) {
    let Some((&selector, input)) = data.split_first() else {
        return;
    };
    let stage = [
        SocksStage::Greeting,
        SocksStage::UsernamePassword,
        SocksStage::Request,
    ][usize::from(selector % 3)];

    let whole = parse(stage, input);
    let consumed = match &whole {
        Ok(Parsed::Need(total)) => {
            assert!(
                *total > input.len() && *total <= MAX_MESSAGE_LEN,
                "Need({total}) for {} bytes",
                input.len()
            );
            None
        }
        Ok(Parsed::Done { message, consumed }) => {
            assert!(
                (1..=input.len().min(MAX_MESSAGE_LEN)).contains(consumed),
                "consumed {consumed} of {} bytes",
                input.len()
            );
            check_message(message);
            Some(*consumed)
        }
        Err(err) => {
            assert_error(err);
            None
        }
    };

    // The incremental driver: give exactly what `Need` asks for, as `negotiate` does.
    let mut given = 0;
    let mut steps = 0;
    let incremental = loop {
        steps += 1;
        assert!(steps <= MAX_MESSAGE_LEN + 1, "Need does not converge");
        let result = parse(stage, &input[..given]);
        match result {
            Ok(Parsed::Need(total)) => {
                assert!(total > given && total <= MAX_MESSAGE_LEN);
                if total > input.len() {
                    break None;
                }
                given = total;
            }
            other => break Some(other),
        }
    };
    match (&whole, incremental) {
        (Ok(Parsed::Need(_)), None) => {}
        (Ok(Parsed::Need(_)), Some(_)) => {
            // Asking for more bytes than the input holds ends the loop, so a `Done` or an error
            // here would contradict the whole-input verdict.
            panic!("the whole input is incomplete but the incremental parse finished");
        }
        (
            Ok(Parsed::Done { .. }),
            Some(Ok(Parsed::Done {
                consumed: again, ..
            })),
        ) => {
            assert_eq!(Some(again), consumed);
            assert!(given <= again, "asked for more than the message holds");
            assert_eq!(
                format_message(&whole),
                format_message(&parse(stage, &input[..again]))
            );
        }
        (Err(a), Some(Err(b))) => assert_eq!(a.to_string(), b.to_string()),
        // An error is reported as soon as its byte is visible; the driver may still be waiting
        // for the rest of a message it has not seen to be bad.
        (Err(_), None) => {}
        (whole, incremental) => {
            panic!("whole {whole:?} and incremental {incremental:?} disagree")
        }
    }
}

fn assert_error(err: &SocksError) {
    let text = err.to_string();
    assert!(
        !text.contains(char::is_control),
        "error text carries a control character: {text:?}"
    );
    if let Some(code) = err.reply_code() {
        assert!(code != 0, "an error replies with success");
    }
}

fn check_message(message: &SocksMessage) {
    match message {
        SocksMessage::Greeting(_) => {}
        SocksMessage::UsernamePassword(credentials) => {
            assert!((1..=255).contains(&credentials.username.len()));
            assert!((1..=255).contains(&credentials.password.expose_secret().len()));
        }
        SocksMessage::Request(target) => {
            assert_ne!(target.port, 0);
            if let SocksHost::Domain(domain) = &target.host {
                assert!(
                    !domain.is_empty()
                        && domain.len() <= 255
                        && !domain.chars().any(|c| c.is_control() || c.is_whitespace()),
                    "unsafe domain {domain:?}"
                );
            }
            assert!(!target.host_string().is_empty(), "a request without a host");
        }
    }
}

/// A comparable rendering of a message (passwords are exposed on purpose: both sides are the
/// harness's own copies).
fn format_message(result: &Result<Parsed<SocksMessage>, SocksError>) -> String {
    match result {
        Ok(Parsed::Done { message, consumed }) => match message {
            SocksMessage::UsernamePassword(credentials) => format!(
                "{consumed} {:?} {:?}",
                credentials.username,
                credentials.password.expose_secret()
            ),
            other => format!("{consumed} {other:?}"),
        },
        other => format!("{other:?}"),
    }
}
