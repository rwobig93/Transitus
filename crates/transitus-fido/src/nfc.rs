//! CTAP2 over ISO 7816-4 APDUs (CTAP 2.1, section 11.3), the transport of NFC security keys.
//!
//! [`NfcChannel::open`] selects the FIDO applet (AID `A0000006472F0001`); a CTAP2 command then
//! goes out as NFCCTAP_MSG (`80 10 00 00`), split into short APDUs of [`CHUNK`] bytes chained
//! with CLA `90`, and its answer is read on with GET RESPONSE (`80 C0`) while the key reports
//! more data (`61 xx`). P1 does not offer NFCCTAP_GETRESPONSE, as libfido2 does not; a key that
//! still reports a status update (`91 00`) is polled with NFCCTAP_GETRESPONSE (`80 11`) and its
//! status reaches the caller like a CTAPHID KEEPALIVE.
//!
//! NFC has no cancel command: a cancel or the timeout is noticed between APDUs, and a key that
//! keeps one APDU open finishes it first. The card access itself is [`CardIo`]; [`reader`]
//! implements it over PC/SC. APDU contents are never logged.

pub mod reader;

use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use crate::FidoError;
use crate::ctap::CtapChannel;
use crate::ctaphid::{CtapReply, Exchange, KeepAlive};

/// The FIDO applet: RID `A000000647`, PIX `2F0001`.
pub const FIDO_AID: [u8; 8] = [0xA0, 0x00, 0x00, 0x06, 0x47, 0x2F, 0x00, 0x01];
/// Data bytes per chained command APDU (libfido2 uses the same).
pub const CHUNK: usize = 240;
/// The longest answer read from a key.
pub const MAX_RESPONSE: usize = 65_536;

const SW_OK: u16 = 0x9000;
const SW_STATUS_UPDATE: u16 = 0x9100;
const SW1_MORE_DATA: u8 = 0x61;
const SW_FILE_NOT_FOUND: u16 = 0x6A82;
const NFCCTAP_MSG: u8 = 0x10;
const NFCCTAP_GETRESPONSE: u8 = 0x11;
const GET_RESPONSE: u8 = 0xC0;
const CLA_PROPRIETARY: u8 = 0x80;
const CLA_CHAINING: u8 = 0x10;
/// What the applet answers SELECT with: CTAP1 and maybe CTAP2, or CTAP2 only.
const VERSIONS: [&[u8]; 2] = [b"U2F_V2", b"FIDO_2_0"];
/// How long to wait between NFCCTAP_GETRESPONSE polls.
const STATUS_POLL: Duration = Duration::from_millis(100);

/// One card that exchanges APDUs.
pub trait CardIo {
    /// Sends one command APDU and returns the response APDU: its data, then SW1 and SW2.
    fn transmit(&mut self, apdu: &[u8]) -> Result<Vec<u8>, FidoError>;
}

/// The FIDO applet of one NFC key, selected.
pub struct NfcChannel<C> {
    card: C,
}

impl<C: CardIo> NfcChannel<C> {
    /// Selects the FIDO applet; [`FidoError::NoDevice`] when the card has none.
    pub fn open(mut card: C) -> Result<Self, FidoError> {
        let mut select = vec![0x00, 0xA4, 0x04, 0x00, FIDO_AID.len() as u8];
        select.extend_from_slice(&FIDO_AID);
        select.push(0x00);
        let (version, sw) = response(&mut card, &select, 0x00)?;
        match sw {
            SW_OK if VERSIONS.contains(&version.as_slice()) => Ok(Self { card }),
            SW_OK | SW_FILE_NOT_FOUND => Err(FidoError::NoDevice),
            sw => Err(status_error(sw)),
        }
    }

    pub fn into_inner(self) -> C {
        self.card
    }

    /// Sends a CTAP2 command byte with its CBOR parameters as NFCCTAP_MSG and returns the
    /// status byte plus the CBOR of the response.
    pub fn ctap2(
        &mut self,
        command: u8,
        cbor: &[u8],
        mut exchange: Exchange<'_>,
    ) -> Result<CtapReply, FidoError> {
        let deadline = Instant::now() + exchange.timeout;
        let flag = exchange.cancelled;
        let cancelled = || flag.is_some_and(|flag| flag.load(Ordering::Acquire));
        let mut message = Vec::with_capacity(1 + cbor.len());
        message.push(command);
        message.extend_from_slice(cbor);
        let chunks: Vec<&[u8]> = message.chunks(CHUNK).collect();
        let (last, chained) = chunks.split_last().expect("a message has its command byte");
        for chunk in chained {
            if cancelled() {
                return Err(FidoError::Cancelled);
            }
            let reply = self
                .card
                .transmit(&apdu(CLA_PROPRIETARY | CLA_CHAINING, chunk, false))?;
            match split(&reply)? {
                (_, SW_OK) => {}
                (_, sw) => return Err(status_error(sw)),
            }
        }
        if cancelled() {
            return Err(FidoError::Cancelled);
        }
        let (mut data, mut sw) = response(
            &mut self.card,
            &apdu(CLA_PROPRIETARY, last, true),
            CLA_PROPRIETARY,
        )?;
        while sw == SW_STATUS_UPDATE {
            if let (Some(observer), Some(&status)) = (exchange.on_keepalive.as_mut(), data.first())
            {
                observer(KeepAlive::from_status(status));
            }
            if cancelled() {
                return Err(FidoError::Cancelled);
            }
            if Instant::now() >= deadline {
                return Err(FidoError::Timeout);
            }
            std::thread::sleep(STATUS_POLL);
            (data, sw) = response(
                &mut self.card,
                &[CLA_PROPRIETARY, NFCCTAP_GETRESPONSE, 0x00, 0x00, 0x00],
                CLA_PROPRIETARY,
            )?;
        }
        match sw {
            SW_OK => CtapReply::split(data),
            sw => Err(status_error(sw)),
        }
    }
}

impl<C: CardIo> CtapChannel for NfcChannel<C> {
    fn ctap2(
        &mut self,
        command: u8,
        cbor: &[u8],
        exchange: Exchange<'_>,
    ) -> Result<CtapReply, FidoError> {
        NfcChannel::ctap2(self, command, cbor, exchange)
    }
}

/// An NFCCTAP_MSG short APDU carrying `data`; the last one of a chain asks for any answer
/// length (Le `00`).
fn apdu(cla: u8, data: &[u8], last: bool) -> Vec<u8> {
    let mut apdu = Vec::with_capacity(6 + data.len());
    apdu.extend_from_slice(&[cla, NFCCTAP_MSG, 0x00, 0x00]);
    apdu.push(u8::try_from(data.len()).expect("a chunk fits a short APDU"));
    apdu.extend_from_slice(data);
    if last {
        apdu.push(0x00);
    }
    apdu
}

/// Sends `command` and reads the whole answer, with GET RESPONSE (class `cla`) while the card
/// reports more data. The data and the final status word.
fn response<C: CardIo>(card: &mut C, command: &[u8], cla: u8) -> Result<(Vec<u8>, u16), FidoError> {
    let mut data = Vec::new();
    let mut reply = card.transmit(command)?;
    loop {
        let (chunk, sw) = split(&reply)?;
        if data.len() + chunk.len() > MAX_RESPONSE {
            return Err(FidoError::Protocol(
                "an NFC answer over the size limit".into(),
            ));
        }
        data.extend_from_slice(chunk);
        let [sw1, sw2] = sw.to_be_bytes();
        if sw1 != SW1_MORE_DATA {
            return Ok((data, sw));
        }
        reply = card.transmit(&[cla, GET_RESPONSE, 0x00, 0x00, sw2])?;
    }
}

/// A response APDU's data and status word.
fn split(reply: &[u8]) -> Result<(&[u8], u16), FidoError> {
    match reply {
        [data @ .., sw1, sw2] => Ok((data, u16::from_be_bytes([*sw1, *sw2]))),
        _ => Err(FidoError::Protocol(
            "an NFC answer without a status word".into(),
        )),
    }
}

fn status_error(sw: u16) -> FidoError {
    FidoError::Protocol(format!("the NFC key answered status {sw:04X}"))
}

#[cfg(test)]
pub(crate) mod fake {
    use std::collections::VecDeque;

    use super::*;

    /// A card that answers from a queue and records every APDU.
    #[derive(Default)]
    pub struct ScriptedCard {
        pub replies: VecDeque<Vec<u8>>,
        pub sent: Vec<Vec<u8>>,
    }

    impl ScriptedCard {
        pub fn answering(replies: impl IntoIterator<Item = Vec<u8>>) -> Self {
            Self {
                replies: replies.into_iter().collect(),
                sent: Vec::new(),
            }
        }
    }

    impl CardIo for ScriptedCard {
        fn transmit(&mut self, apdu: &[u8]) -> Result<Vec<u8>, FidoError> {
            self.sent.push(apdu.to_vec());
            self.replies
                .pop_front()
                .ok_or_else(|| FidoError::Protocol("no scripted answer".into()))
        }
    }

    /// `data` followed by the status word `sw`.
    pub fn with_sw(data: &[u8], sw: u16) -> Vec<u8> {
        let mut reply = data.to_vec();
        reply.extend_from_slice(&sw.to_be_bytes());
        reply
    }

    /// An applet already selected.
    pub fn selected(replies: impl IntoIterator<Item = Vec<u8>>) -> NfcChannel<ScriptedCard> {
        NfcChannel {
            card: ScriptedCard::answering(replies),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicBool;

    use super::fake::*;
    use super::*;

    #[test]
    fn select_names_the_fido_aid_and_accepts_both_version_strings() {
        for version in [&b"U2F_V2"[..], b"FIDO_2_0"] {
            let card = ScriptedCard::answering([with_sw(version, SW_OK)]);
            let channel = NfcChannel::open(card).expect("selected");
            assert_eq!(
                channel.into_inner().sent,
                [vec![
                    0x00, 0xA4, 0x04, 0x00, 0x08, 0xA0, 0x00, 0x00, 0x06, 0x47, 0x2F, 0x00, 0x01,
                    0x00
                ]]
            );
        }
    }

    #[test]
    fn a_card_without_the_applet_is_no_device() {
        for reply in [with_sw(&[], 0x6A82), with_sw(b"PIV", SW_OK)] {
            let card = ScriptedCard::answering([reply]);
            assert_eq!(
                NfcChannel::open(card).err(),
                Some(FidoError::NoDevice),
                "not a FIDO key"
            );
        }
    }

    #[test]
    fn a_short_command_is_one_apdu_with_le() {
        let mut channel = selected([with_sw(&[0x00, 0xA0], SW_OK)]);
        let reply = channel
            .ctap2(0x04, &[], Exchange::default())
            .expect("reply");
        assert_eq!(
            reply,
            CtapReply {
                status: 0,
                data: vec![0xA0]
            }
        );
        assert_eq!(
            channel.into_inner().sent,
            [vec![0x80, 0x10, 0x00, 0x00, 0x01, 0x04, 0x00]]
        );
    }

    /// CTAP 2.1, 11.3.6: commands over a short APDU are chained with CLA 0x90.
    #[test]
    fn a_long_command_is_chained_in_chunks_of_240() {
        let cbor: Vec<u8> = (0..300u16).map(|n| n as u8).collect();
        let mut channel = selected([with_sw(&[], SW_OK), with_sw(&[0x00], SW_OK)]);
        channel
            .ctap2(0x01, &cbor, Exchange::default())
            .expect("reply");
        let sent = channel.into_inner().sent;
        assert_eq!(sent.len(), 2);
        assert_eq!(&sent[0][..5], [0x90, 0x10, 0x00, 0x00, 240]);
        assert_eq!(sent[0].len(), 5 + 240, "no Le while chaining");
        assert_eq!(sent[0][5], 0x01, "the command byte leads");
        assert_eq!(&sent[1][..5], [0x80, 0x10, 0x00, 0x00, 61]);
        assert_eq!(sent[1].last(), Some(&0x00), "Le on the last");
        let mut joined = sent[0][5..].to_vec();
        joined.extend_from_slice(&sent[1][5..sent[1].len() - 1]);
        let mut expected = vec![0x01];
        expected.extend_from_slice(&cbor);
        assert_eq!(joined, expected);
    }

    /// CTAP 2.1, 11.3.6: a long answer comes in pieces read with GET RESPONSE.
    #[test]
    fn a_long_answer_is_read_on_with_get_response() {
        let mut channel = selected([
            with_sw(&[0x00, 1, 2], 0x6105),
            with_sw(&[3, 4, 5, 6, 7], 0x6100),
            with_sw(&[8], SW_OK),
        ]);
        let reply = channel
            .ctap2(0x02, &[0xA0], Exchange::default())
            .expect("reply");
        assert_eq!(reply.data, [1, 2, 3, 4, 5, 6, 7, 8]);
        let sent = channel.into_inner().sent;
        assert_eq!(sent[1], [0x80, 0xC0, 0x00, 0x00, 0x05]);
        assert_eq!(sent[2], [0x80, 0xC0, 0x00, 0x00, 0x00]);
    }

    #[test]
    fn a_status_update_is_polled_and_reported_as_keepalive() {
        let mut channel = selected([
            with_sw(&[0x02], SW_STATUS_UPDATE),
            with_sw(&[0x00, 0xA0], SW_OK),
        ]);
        let mut seen = Vec::new();
        let mut observer = |state| seen.push(state);
        channel
            .ctap2(
                0x02,
                &[0xA0],
                Exchange {
                    on_keepalive: Some(&mut observer),
                    ..Exchange::default()
                },
            )
            .expect("reply");
        assert_eq!(seen, [KeepAlive::UserPresenceNeeded]);
        assert_eq!(channel.into_inner().sent[1], [0x80, 0x11, 0x00, 0x00, 0x00]);
    }

    #[test]
    fn a_cancel_stops_before_the_next_apdu() {
        let flag = AtomicBool::new(true);
        let mut channel = selected([]);
        let result = channel.ctap2(
            0x02,
            &[0xA0],
            Exchange {
                cancelled: Some(&flag),
                ..Exchange::default()
            },
        );
        assert_eq!(result, Err(FidoError::Cancelled));
        assert!(channel.into_inner().sent.is_empty());

        let flag = AtomicBool::new(false);
        let mut channel = selected([with_sw(&[0x01], SW_STATUS_UPDATE)]);
        let mut cancel = |_| flag.store(true, Ordering::Release);
        let result = channel.ctap2(
            0x02,
            &[0xA0],
            Exchange {
                cancelled: Some(&flag),
                on_keepalive: Some(&mut cancel),
                ..Exchange::default()
            },
        );
        assert_eq!(result, Err(FidoError::Cancelled));
    }

    #[test]
    fn error_status_words_and_broken_answers_are_protocol_errors() {
        let mut channel = selected([with_sw(&[], 0x6700)]);
        assert!(matches!(
            channel.ctap2(0x04, &[], Exchange::default()),
            Err(FidoError::Protocol(message)) if message.contains("6700")
        ));
        let mut channel = selected([vec![0x90]]);
        assert!(matches!(
            channel.ctap2(0x04, &[], Exchange::default()),
            Err(FidoError::Protocol(_))
        ));
    }

    #[test]
    fn an_answer_over_the_limit_is_refused() {
        let piece = with_sw(&[0u8; 256], 0x6100);
        let mut channel = selected(std::iter::repeat_n(piece, MAX_RESPONSE / 256 + 2));
        assert!(matches!(
            channel.ctap2(0x04, &[], Exchange::default()),
            Err(FidoError::Protocol(_))
        ));
    }
}
