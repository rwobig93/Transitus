//! Touch to select: with several keys connected, the one the user touches is the one to use.
//!
//! Every candidate gets the CTAP 2.1 `authenticatorSelection` command (0x0B), which completes
//! when its key is touched. A key without that command gets a throwaway `makeCredential` with an
//! empty `pinUvAuthParam` instead, the way libfido2 does: the authenticator waits for the touch
//! and then answers "no PIN set" or "PIN invalid" without creating anything. The first key to
//! complete wins and the others are cancelled.

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use crate::FidoError;
use crate::ctaphid::{CtapHid, CtapReply, HidIo, Poll, cmd};

const AUTHENTICATOR_SELECTION: u8 = 0x0B;
const MAKE_CREDENTIAL: u8 = 0x01;
/// CTAP1_ERR_INVALID_COMMAND: the authenticator does not know the command.
const INVALID_COMMAND: u8 = 0x01;
const POLL_SLICE: Duration = Duration::from_millis(20);
const DRAIN: Duration = Duration::from_millis(300);

/// What the selection reports to the caller while it waits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Selecting {
    /// The keys are blinking; the user should touch the one to use.
    TouchRequested,
}

/// Limits of one selection.
pub struct Selection<'a> {
    pub timeout: Duration,
    pub cancelled: Option<&'a AtomicBool>,
    pub on_event: Option<&'a mut dyn FnMut(Selecting)>,
}

impl Default for Selection<'_> {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(30),
            cancelled: None,
            on_event: None,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Request {
    Selection,
    Dummy,
}

/// The throwaway `makeCredential` parameters: a zero client data hash, a dummy relying party
/// and user, ES256, and an empty `pinUvAuthParam` (key 8) under protocol 1 (key 9).
fn dummy_make_credential() -> Vec<u8> {
    fn text(out: &mut Vec<u8>, value: &str) {
        out.push(0x60 | u8::try_from(value.len()).expect("short text"));
        out.extend_from_slice(value.as_bytes());
    }
    let mut out = vec![0xA6, 0x01, 0x58, 0x20];
    out.extend_from_slice(&[0; 32]);
    out.extend_from_slice(&[0x02, 0xA2]);
    text(&mut out, "id");
    text(&mut out, ".dummy");
    text(&mut out, "name");
    text(&mut out, "dummy");
    out.extend_from_slice(&[0x03, 0xA2]);
    text(&mut out, "id");
    out.extend_from_slice(&[0x41, 0x00]);
    text(&mut out, "name");
    text(&mut out, "dummy");
    out.extend_from_slice(&[0x04, 0x81, 0xA2]);
    text(&mut out, "alg");
    out.push(0x26);
    text(&mut out, "type");
    text(&mut out, "public-key");
    out.extend_from_slice(&[0x08, 0x40, 0x09, 0x01]);
    out
}

/// Whether a reply to the throwaway `makeCredential` means the user touched the key.
fn touched_by_dummy(status: u8) -> bool {
    matches!(status, 0x00 | 0x31 | 0x35)
}

struct Candidate<'a, T> {
    channel: &'a mut CtapHid<T>,
    request: Request,
}

/// Waits for the user to touch one of `channels` and returns its index. One channel is selected
/// without a touch. The other channels are cancelled and left clean.
pub fn select_by_touch<T: HidIo>(
    channels: &mut [CtapHid<T>],
    mut selection: Selection<'_>,
) -> Result<usize, FidoError> {
    match channels.len() {
        0 => return Err(FidoError::NoDevice),
        1 => return Ok(0),
        _ => {}
    }
    let mut candidates: Vec<Option<Candidate<'_, T>>> = Vec::new();
    for channel in channels.iter_mut() {
        channel.send(cmd::CBOR, &[AUTHENTICATOR_SELECTION])?;
        candidates.push(Some(Candidate {
            channel,
            request: Request::Selection,
        }));
    }
    if let Some(observer) = selection.on_event.as_mut() {
        observer(Selecting::TouchRequested);
    }

    let deadline = Instant::now() + selection.timeout;
    let mut last_error = None;
    let outcome = loop {
        if selection
            .cancelled
            .is_some_and(|flag| flag.load(Ordering::Acquire))
        {
            break Err(FidoError::Cancelled);
        }
        if Instant::now() >= deadline {
            break Err(FidoError::Timeout);
        }
        if candidates.iter().all(Option::is_none) {
            break Err(last_error.take().unwrap_or(FidoError::NoDevice));
        }
        let mut winner = None;
        for (index, slot) in candidates.iter_mut().enumerate() {
            let Some(candidate) = slot else { continue };
            match candidate.channel.poll(POLL_SLICE) {
                Ok(Poll::Idle | Poll::KeepAlive(_)) => {}
                Ok(Poll::Message {
                    cmd: cmd::CBOR,
                    data,
                }) => {
                    let reply = match CtapReply::split(data) {
                        Ok(reply) => reply,
                        Err(err) => {
                            last_error = Some(err);
                            *slot = None;
                            continue;
                        }
                    };
                    let touched = match candidate.request {
                        Request::Selection => reply.status == 0,
                        Request::Dummy => touched_by_dummy(reply.status),
                    };
                    if touched {
                        winner = Some(index);
                        break;
                    }
                    if candidate.request == Request::Selection && reply.status == INVALID_COMMAND {
                        let sent = candidate.channel.send(cmd::CBOR, &dummy_request());
                        match sent {
                            Ok(()) => candidate.request = Request::Dummy,
                            Err(err) => {
                                last_error = Some(err);
                                *slot = None;
                            }
                        }
                        continue;
                    }
                    last_error = Some(FidoError::from_status(reply.status));
                    *slot = None;
                }
                Ok(Poll::Message { .. }) => {}
                Err(err) => {
                    last_error = Some(err);
                    *slot = None;
                }
            }
        }
        if let Some(index) = winner {
            break Ok(index);
        }
    };

    for (index, slot) in candidates.iter_mut().enumerate() {
        let Some(candidate) = slot else { continue };
        if outcome == Ok(index) {
            continue;
        }
        if candidate.channel.cancel().is_ok() {
            drain(candidate.channel);
        }
    }
    outcome
}

fn dummy_request() -> Vec<u8> {
    let mut request = vec![MAKE_CREDENTIAL];
    request.extend_from_slice(&dummy_make_credential());
    request
}

/// Reads and drops what a cancelled key still sends, so its next exchange starts clean.
fn drain<T: HidIo>(channel: &mut CtapHid<T>) {
    let deadline = Instant::now() + DRAIN;
    while Instant::now() < deadline {
        match channel.poll(POLL_SLICE) {
            Ok(Poll::Message { .. }) | Err(_) => return,
            Ok(_) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ctaphid::fake::*;

    fn quick<'a>() -> Selection<'a> {
        Selection {
            timeout: Duration::from_millis(300),
            ..Selection::default()
        }
    }

    fn answered(status: u8) -> Vec<[u8; 64]> {
        packets(CID, cmd::CBOR, &[status])
    }

    #[test]
    fn a_single_key_is_selected_without_a_touch() {
        let mut keys = [channel(Vec::new())];
        assert_eq!(select_by_touch(&mut keys, quick()), Ok(0));
        assert!(
            keys.into_iter()
                .next()
                .unwrap()
                .into_inner()
                .written
                .is_empty()
        );
    }

    #[test]
    fn no_key_is_no_device() {
        let mut keys: [CtapHid<FakeDevice>; 0] = [];
        assert_eq!(
            select_by_touch(&mut keys, quick()),
            Err(FidoError::NoDevice)
        );
    }

    #[test]
    fn the_key_that_answers_the_selection_wins_and_the_other_is_cancelled() {
        let mut keys = [channel(vec![keepalive(CID, 2)]), channel(answered(0))];
        let mut events = Vec::new();
        let mut observe = |event| events.push(event);

        let chosen = select_by_touch(
            &mut keys,
            Selection {
                on_event: Some(&mut observe),
                ..quick()
            },
        );

        assert_eq!(chosen, Ok(1));
        assert_eq!(events, [Selecting::TouchRequested]);
        let [loser, winner] = keys.map(|key| key.into_inner().written);
        assert_eq!(&winner[0][7..8], &[AUTHENTICATOR_SELECTION]);
        assert_eq!(winner.len(), 1, "the winner is not cancelled");
        assert_eq!(&loser[0][7..8], &[AUTHENTICATOR_SELECTION]);
        assert_eq!(loser.last().unwrap()[4], cmd::CANCEL);
    }

    #[test]
    fn a_key_without_the_selection_command_gets_the_throwaway_make_credential() {
        let mut script = answered(INVALID_COMMAND);
        script.extend(answered(0x35));
        let mut keys = [channel(script), channel(Vec::new())];

        let chosen = select_by_touch(&mut keys, quick());

        assert_eq!(chosen, Ok(0));
        let written = keys.map(|key| key.into_inner().written);
        let dummy = dummy_request();
        assert_eq!(
            written[0].len(),
            1 + packets(CID, cmd::CBOR, &dummy).len(),
            "selection, then the dummy request"
        );
        assert_eq!(&written[0][1][7..], &dummy[..57]);
        assert_eq!(written[0][1][4], cmd::CBOR);
    }

    #[test]
    fn a_key_that_fails_drops_out_and_the_other_can_still_win() {
        let mut keys = [channel(answered(0x27)), channel(answered(0))];
        assert_eq!(select_by_touch(&mut keys, quick()), Ok(1));
    }

    #[test]
    fn all_keys_failing_reports_the_last_failure() {
        let mut keys = [channel(answered(0x36)), channel(answered(0x36))];
        assert_eq!(
            select_by_touch(&mut keys, quick()),
            Err(FidoError::PinRequired)
        );
    }

    #[test]
    fn nobody_touching_times_out_and_cancels_both() {
        let mut keys = [channel(Vec::new()), channel(Vec::new())];

        assert_eq!(select_by_touch(&mut keys, quick()), Err(FidoError::Timeout));

        for key in keys {
            assert_eq!(key.into_inner().written.last().unwrap()[4], cmd::CANCEL);
        }
    }

    #[test]
    fn the_cancel_flag_ends_the_selection() {
        let flag = AtomicBool::new(true);
        let mut keys = [channel(Vec::new()), channel(Vec::new())];
        let result = select_by_touch(
            &mut keys,
            Selection {
                cancelled: Some(&flag),
                ..quick()
            },
        );
        assert_eq!(result, Err(FidoError::Cancelled));
    }

    #[test]
    fn the_throwaway_request_is_the_canonical_cbor_of_the_documented_map() {
        let expected = [
            "a6",
            "015820",
            &"00".repeat(32),
            "02a2",
            "626964",
            "662e64756d6d79",
            "646e616d65",
            "6564756d6d79",
            "03a2",
            "626964",
            "4100",
            "646e616d65",
            "6564756d6d79",
            "0481a2",
            "63616c67",
            "26",
            "6474797065",
            "6a7075626c69632d6b6579",
            "08400901",
        ]
        .concat();
        let hex: String = dummy_make_credential()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        assert_eq!(hex, expected);
    }
}
