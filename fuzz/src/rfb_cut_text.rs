//! `rfb_cut_text` target: the body of a `ServerCutText` message of a hostile VNC server through
//! `transitus_rfb`, plain Latin-1 text or an Extended Clipboard message with its inflated formats.
//!
//! Input: 1 header byte (odd: the client advertised the Extended Clipboard encoding) and what the
//! server sent after the message type: 3 padding bytes, the signed length and the payload.
//! Invariants asserted (a failure is a defect in `transitus-rfb`, never in this harness):
//!
//! - an extended message is only accepted when the client advertised the encoding;
//! - plain text and the inflated formats together stay within `MAX_CUT_TEXT_LEN`;
//! - a message that can be sent again parses back to the same message.
//!
//! Seeds in `fuzz/corpus/rfb_cut_text/` come from `seeds_protocols.rs`.

use transitus_rfb::messages::MAX_CUT_TEXT_LEN;
use transitus_rfb::pseudo::extended_clipboard::{CutText, ExtendedClipboardMessage};

/// Runs one fuzz input.
pub fn run(data: &[u8]) {
    let Some((&header, mut body)) = data.split_first() else {
        return;
    };
    let extended_advertised = header % 2 == 1;
    let read = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(CutText::read(&mut body, extended_advertised));
    match read {
        Ok(CutText::Plain(text)) => assert_bounded(text.len()),
        Ok(CutText::Extended(message)) => {
            assert!(extended_advertised, "accepted without the encoding");
            check(&message);
        }
        Err(_) => {}
    }
}

fn check(message: &ExtendedClipboardMessage) {
    if let ExtendedClipboardMessage::Provide(items) = message {
        assert_bounded(items.iter().map(|item| item.data.len()).sum());
    }
    let Ok(payload) = message.to_payload() else {
        return;
    };
    assert_bounded(payload.len());
    let again = ExtendedClipboardMessage::parse(&payload).expect("a built payload parses");
    assert_eq!(&again, message);
}

fn assert_bounded(len: usize) {
    assert!(len <= MAX_CUT_TEXT_LEN as usize, "{len} bytes");
}
