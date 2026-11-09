//! CTAP2 over Bluetooth Low Energy (CTAP 2.1, section 11.4), the transport of BLE security keys.
//!
//! A key offers the FIDO GATT service ([`SERVICE_UUID`]) with four characteristics: the client
//! writes request fragments to fidoControlPoint, the key notifies answer fragments on fidoStatus,
//! fidoControlPointLength gives the fragment size (20 to 512 bytes) and
//! fidoServiceRevisionBitfield the protocol revisions it speaks, of which the client selects one
//! by writing it back. [`BleChannel::open`] selects FIDO2 ([`REVISION_FIDO2`]); a key without it
//! speaks only U2F and is not used.
//!
//! A message is a command byte, a 2-byte big-endian length and the data, split into fragments of
//! the control point length: the first ("initialisation") fragment carries the command and length
//! (its command byte has the high bit set), each further ("continuation") fragment a sequence
//! number that counts from 0x00 to 0x7F and wraps to 0x00. CTAP2 commands travel as MSG; while
//! the key works it sends KEEPALIVE, reported like a CTAPHID KEEPALIVE; CANCEL asks it to abandon
//! a request, which it then answers with CTAP2_ERR_KEEPALIVE_CANCEL.
//!
//! The GATT access itself is [`BleIo`]; [`bluez`] implements it over BlueZ on Linux and
//! [`platform`] names what the running platform offers. Fragment contents are never logged.

#[cfg(any(target_os = "linux", test))]
pub mod bluez;

use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use crate::FidoError;
use crate::ctap::CtapChannel;
use crate::ctaphid::{CtapReply, Exchange, KeepAlive, Poll};

/// The FIDO GATT service, `0xFFFD` in the Bluetooth base UUID.
pub const SERVICE_UUID: &str = "0000fffd-0000-1000-8000-00805f9b34fb";
/// fidoControlPoint: request fragments are written here.
pub const CONTROL_POINT_UUID: &str = "f1d0fff1-deaa-ecee-b42f-c9ba7ed623bb";
/// fidoStatus: answer fragments arrive as notifications.
pub const STATUS_UUID: &str = "f1d0fff2-deaa-ecee-b42f-c9ba7ed623bb";
/// fidoControlPointLength: the fragment size, 2 bytes big-endian.
pub const CONTROL_POINT_LENGTH_UUID: &str = "f1d0fff3-deaa-ecee-b42f-c9ba7ed623bb";
/// fidoServiceRevisionBitfield: the revisions offered, and the one selected.
pub const SERVICE_REVISION_BITFIELD_UUID: &str = "f1d0fff4-deaa-ecee-b42f-c9ba7ed623bb";

/// The FIDO2 bit of fidoServiceRevisionBitfield (U2F 1.1 is 0x80, U2F 1.2 0x40).
pub const REVISION_FIDO2: u8 = 0x20;
/// The smallest and largest fragment the specification allows.
pub const MIN_FRAGMENT: usize = 20;
pub const MAX_FRAGMENT: usize = 512;
/// The most data one message carries: its length field has 16 bits.
pub const MAX_MESSAGE: usize = u16::MAX as usize;

/// BLE frame command bytes (CTAP 2.1, section 11.4.4.3).
pub mod cmd {
    pub const PING: u8 = 0x81;
    pub const KEEPALIVE: u8 = 0x82;
    pub const MSG: u8 = 0x83;
    pub const CANCEL: u8 = 0xBE;
    pub const ERROR: u8 = 0xBF;
}

const INIT_HEADER: usize = 3;
const MAX_SEQUENCE: u8 = 0x7F;
const POLL_SLICE: Duration = Duration::from_millis(100);
/// How long a key may take between the fragments of one answer; BLE connection intervals make
/// this longer than over USB.
const FRAGMENT_GAP: Duration = Duration::from_secs(3);
/// How long a cancelled exchange waits for the key to answer the cancelled request.
const CANCEL_GRACE: Duration = Duration::from_secs(2);

/// The FIDO GATT characteristics of one connected key.
pub trait BleIo {
    /// Reads fidoControlPointLength.
    fn read_control_point_length(&mut self) -> Result<Vec<u8>, FidoError>;
    /// Reads fidoServiceRevisionBitfield.
    fn read_service_revision(&mut self) -> Result<Vec<u8>, FidoError>;
    /// Writes `revision` (one bit) to fidoServiceRevisionBitfield.
    fn write_service_revision(&mut self, revision: u8) -> Result<(), FidoError>;
    /// Writes one fragment to fidoControlPoint.
    fn write_control_point(&mut self, fragment: &[u8]) -> Result<(), FidoError>;
    /// The next fidoStatus notification, or `None` when none arrived within `timeout`.
    fn receive_status(&mut self, timeout: Duration) -> Result<Option<Vec<u8>>, FidoError>;
}

/// The fragments of one message of `command` with `data`, `fragment` bytes at most each.
pub fn fragments(command: u8, data: &[u8], fragment: usize) -> Result<Vec<Vec<u8>>, FidoError> {
    if data.len() > MAX_MESSAGE {
        return Err(FidoError::Protocol(format!(
            "a request of {} bytes exceeds the {MAX_MESSAGE} byte limit",
            data.len()
        )));
    }
    let fragment = fragment.clamp(MIN_FRAGMENT, MAX_FRAGMENT);
    let len = u16::try_from(data.len()).expect("MAX_MESSAGE fits in 16 bits");
    let head = data.len().min(fragment - INIT_HEADER);
    let mut first = Vec::with_capacity(INIT_HEADER + head);
    first.push(command);
    first.extend_from_slice(&len.to_be_bytes());
    first.extend_from_slice(&data[..head]);
    let mut out = vec![first];
    let mut sequence = 0u8;
    for chunk in data[head..].chunks(fragment - 1) {
        let mut continuation = Vec::with_capacity(1 + chunk.len());
        continuation.push(sequence);
        continuation.extend_from_slice(chunk);
        out.push(continuation);
        sequence = next_sequence(sequence);
    }
    Ok(out)
}

fn next_sequence(sequence: u8) -> u8 {
    if sequence == MAX_SEQUENCE {
        0
    } else {
        sequence + 1
    }
}

/// Puts messages together from their fragments, on either end of the link.
///
/// A KEEPALIVE inside a message is skipped, as is a continuation fragment outside one (the rest
/// of an abandoned message); a new message inside one and a sequence gap are protocol errors.
#[derive(Debug, Default)]
pub struct Assembler {
    pending: Option<Pending>,
}

#[derive(Debug)]
struct Pending {
    command: u8,
    len: usize,
    data: Vec<u8>,
    next: u8,
}

impl Assembler {
    /// Whether a message has begun and is not complete yet.
    pub fn in_progress(&self) -> bool {
        self.pending.is_some()
    }

    /// Takes one fragment; a complete message comes back as its command and data.
    pub fn push(&mut self, fragment: &[u8]) -> Result<Option<(u8, Vec<u8>)>, FidoError> {
        let Some(&first) = fragment.first() else {
            return Ok(None);
        };
        if first & 0x80 != 0 {
            if self.pending.is_some() {
                if first == cmd::KEEPALIVE {
                    return Ok(None);
                }
                self.pending = None;
                return Err(FidoError::Protocol(
                    "a new message began inside a reply".into(),
                ));
            }
            let [_, high, low, data @ ..] = fragment else {
                return Err(FidoError::Protocol(
                    "a BLE frame shorter than its header".into(),
                ));
            };
            let len = usize::from(u16::from_be_bytes([*high, *low]));
            let mut pending = Pending {
                command: first,
                len,
                data: Vec::with_capacity(len),
                next: 0,
            };
            pending.data.extend_from_slice(&data[..data.len().min(len)]);
            return Ok(self.finish(pending));
        }
        let Some(mut pending) = self.pending.take() else {
            return Ok(None);
        };
        if first != pending.next {
            return Err(FidoError::Protocol(format!(
                "continuation fragment {first} where {} was due",
                pending.next
            )));
        }
        pending.next = next_sequence(pending.next);
        let missing = pending.len - pending.data.len();
        let chunk = &fragment[1..];
        pending
            .data
            .extend_from_slice(&chunk[..chunk.len().min(missing)]);
        Ok(self.finish(pending))
    }

    fn finish(&mut self, pending: Pending) -> Option<(u8, Vec<u8>)> {
        if pending.data.len() >= pending.len {
            Some((pending.command, pending.data))
        } else {
            self.pending = Some(pending);
            None
        }
    }

    /// Drops a message that has begun.
    pub fn reset(&mut self) {
        self.pending = None;
    }
}

/// The FIDO2 revision of one connected BLE key.
pub struct BleChannel<B> {
    io: B,
    fragment: usize,
    assembler: Assembler,
}

impl<B: BleIo> BleChannel<B> {
    /// Selects FIDO2 and reads the fragment size; [`FidoError::NoDevice`] when the key does not
    /// offer FIDO2.
    pub fn open(mut io: B) -> Result<Self, FidoError> {
        let revisions = io.read_service_revision()?;
        if revisions
            .first()
            .is_none_or(|bits| bits & REVISION_FIDO2 == 0)
        {
            return Err(FidoError::NoDevice);
        }
        io.write_service_revision(REVISION_FIDO2)?;
        let fragment = match io.read_control_point_length()?.as_slice() {
            &[high, low] => usize::from(u16::from_be_bytes([high, low])),
            other => {
                return Err(FidoError::Protocol(format!(
                    "a control point length of {} bytes",
                    other.len()
                )));
            }
        };
        if fragment < MIN_FRAGMENT {
            return Err(FidoError::Protocol(format!(
                "a control point length of {fragment}"
            )));
        }
        Ok(Self {
            io,
            // Smaller fragments than the key allows are always accepted.
            fragment: fragment.min(MAX_FRAGMENT),
            assembler: Assembler::default(),
        })
    }

    /// The bytes per fragment written to the key.
    pub fn fragment_size(&self) -> usize {
        self.fragment
    }

    /// Hands the key back.
    pub fn into_inner(self) -> B {
        self.io
    }

    /// Sends one message.
    pub fn send(&mut self, command: u8, data: &[u8]) -> Result<(), FidoError> {
        for fragment in fragments(command, data, self.fragment)? {
            self.io.write_control_point(&fragment)?;
        }
        Ok(())
    }

    /// Asks the key to abandon the pending request; it answers that request, not the CANCEL.
    pub fn cancel(&mut self) -> Result<(), FidoError> {
        self.send(cmd::CANCEL, &[])
    }

    /// Waits up to `wait` for the next message or KEEPALIVE.
    fn poll(&mut self, wait: Duration) -> Result<Poll, FidoError> {
        let mut deadline = Instant::now() + wait;
        loop {
            let remaining = match deadline.checked_duration_since(Instant::now()) {
                Some(remaining) => remaining,
                None if self.assembler.in_progress() => {
                    self.assembler.reset();
                    return Err(FidoError::Protocol(
                        "the reply stopped before its end".into(),
                    ));
                }
                None => return Ok(Poll::Idle),
            };
            let Some(fragment) = self.io.receive_status(remaining)? else {
                continue;
            };
            let began = self.assembler.in_progress();
            match self.assembler.push(&fragment)? {
                Some((cmd::KEEPALIVE, data)) => {
                    return Ok(Poll::KeepAlive(KeepAlive::from_status(
                        data.first().copied().unwrap_or(0),
                    )));
                }
                Some((cmd::ERROR, data)) => {
                    // The code is a big-endian integer; every defined one fits its last byte.
                    return Err(FidoError::Protocol(format!(
                        "BLE error 0x{:02x}",
                        data.last().copied().unwrap_or(0)
                    )));
                }
                Some((command, data)) => return Ok(Poll::Message { cmd: command, data }),
                // A fragment of the reply (not a KEEPALIVE inside it) restarts the gap.
                None if self.assembler.in_progress()
                    && (!began || fragment.first().is_some_and(|byte| byte & 0x80 == 0)) =>
                {
                    deadline = Instant::now() + FRAGMENT_GAP;
                }
                None => {}
            }
        }
    }

    /// Sends `command` and waits for the answer of the same command.
    pub fn transact(
        &mut self,
        command: u8,
        data: &[u8],
        mut exchange: Exchange<'_>,
    ) -> Result<Vec<u8>, FidoError> {
        self.assembler.reset();
        self.send(command, data)?;
        self.await_message(command, &mut exchange)
    }

    fn await_message(
        &mut self,
        command: u8,
        exchange: &mut Exchange<'_>,
    ) -> Result<Vec<u8>, FidoError> {
        let deadline = Instant::now() + exchange.timeout;
        let mut cancelled_at: Option<Instant> = None;
        loop {
            if cancelled_at.is_none()
                && exchange
                    .cancelled
                    .is_some_and(|flag| flag.load(Ordering::Acquire))
            {
                self.cancel()?;
                cancelled_at = Some(Instant::now());
            }
            let limit = cancelled_at.map_or(deadline, |at| at + CANCEL_GRACE);
            let Some(remaining) = limit.checked_duration_since(Instant::now()) else {
                if cancelled_at.is_none() {
                    self.cancel()?;
                    return Err(FidoError::Timeout);
                }
                return Err(FidoError::Cancelled);
            };
            // A reply that has begun is read to its end, past the slice.
            let wait = if self.assembler.in_progress() {
                remaining
            } else {
                remaining.min(POLL_SLICE)
            };
            match self.poll(wait)? {
                Poll::Idle => {}
                Poll::KeepAlive(state) => {
                    if let Some(observer) = exchange.on_keepalive.as_mut() {
                        observer(state);
                    }
                }
                Poll::Message { cmd: reply, data } if reply == command => {
                    return if cancelled_at.is_some() {
                        Err(FidoError::Cancelled)
                    } else {
                        Ok(data)
                    };
                }
                Poll::Message { cmd: reply, .. } => {
                    return Err(FidoError::Protocol(format!(
                        "answer 0x{reply:02x} to command 0x{command:02x}"
                    )));
                }
            }
        }
    }

    /// Sends a CTAP2 command byte with its CBOR parameters as MSG and returns the status byte
    /// plus the CBOR of the response.
    pub fn ctap2(
        &mut self,
        ctap_command: u8,
        cbor: &[u8],
        exchange: Exchange<'_>,
    ) -> Result<CtapReply, FidoError> {
        let mut request = Vec::with_capacity(1 + cbor.len());
        request.push(ctap_command);
        request.extend_from_slice(cbor);
        let reply = self.transact(cmd::MSG, &request, exchange)?;
        CtapReply::split(reply)
    }
}

impl<B: BleIo> CtapChannel for BleChannel<B> {
    fn ctap2(
        &mut self,
        command: u8,
        cbor: &[u8],
        exchange: Exchange<'_>,
    ) -> Result<CtapReply, FidoError> {
        BleChannel::ctap2(self, command, cbor, exchange)
    }
}

/// One BLE key the platform knows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BleDeviceInfo {
    /// What the key opens by (the BlueZ object path on Linux).
    pub path: String,
    /// The Bluetooth address.
    pub address: String,
    /// The name the user gave the key in the desktop's Bluetooth settings, or its own.
    pub name: String,
    /// Connected now; a key that is not may need waking before it answers.
    pub connected: bool,
}

/// The BLE keys of the running platform: BlueZ on Linux, none elsewhere.
pub mod platform {
    #[cfg(target_os = "linux")]
    pub use super::bluez::{BluezLink as BleLink, list_keys};
    #[cfg(not(target_os = "linux"))]
    pub use unsupported::{BleLink, list_keys};

    #[cfg(not(target_os = "linux"))]
    mod unsupported {
        use std::time::Duration;

        use crate::FidoError;
        use crate::ble::{BleDeviceInfo, BleIo};
        use crate::ctap::Limits;

        /// No BLE keys are reached on this platform.
        pub fn list_keys() -> Result<Vec<BleDeviceInfo>, FidoError> {
            Ok(Vec::new())
        }

        /// A link that cannot exist here.
        pub enum BleLink {}

        impl BleLink {
            pub fn open(_path: &str, _limits: Limits<'_>) -> Result<Self, FidoError> {
                Err(FidoError::NoDevice)
            }
        }

        impl BleIo for BleLink {
            fn read_control_point_length(&mut self) -> Result<Vec<u8>, FidoError> {
                match *self {}
            }

            fn read_service_revision(&mut self) -> Result<Vec<u8>, FidoError> {
                match *self {}
            }

            fn write_service_revision(&mut self, _revision: u8) -> Result<(), FidoError> {
                match *self {}
            }

            fn write_control_point(&mut self, _fragment: &[u8]) -> Result<(), FidoError> {
                match *self {}
            }

            fn receive_status(&mut self, _timeout: Duration) -> Result<Option<Vec<u8>>, FidoError> {
                match *self {}
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod fake {
    use std::collections::VecDeque;

    use super::*;

    /// A scripted key: records every fragment written and replays queued notifications.
    pub struct FakeLink {
        pub revisions: Vec<u8>,
        pub length: Vec<u8>,
        pub selected: Vec<u8>,
        pub written: Vec<Vec<u8>>,
        pub incoming: VecDeque<Vec<u8>>,
    }

    impl FakeLink {
        pub fn new(fragment: u16) -> Self {
            Self {
                revisions: vec![0xE0],
                length: fragment.to_be_bytes().to_vec(),
                selected: Vec::new(),
                written: Vec::new(),
                incoming: VecDeque::new(),
            }
        }

        pub fn answering(mut self, frames: impl IntoIterator<Item = Vec<u8>>) -> Self {
            self.incoming.extend(frames);
            self
        }

        /// The messages written, put back together.
        pub fn messages(&self) -> Vec<(u8, Vec<u8>)> {
            let mut assembler = Assembler::default();
            self.written
                .iter()
                .filter_map(|fragment| assembler.push(fragment).expect("well framed"))
                .collect()
        }
    }

    impl BleIo for FakeLink {
        fn read_control_point_length(&mut self) -> Result<Vec<u8>, FidoError> {
            Ok(self.length.clone())
        }

        fn read_service_revision(&mut self) -> Result<Vec<u8>, FidoError> {
            Ok(self.revisions.clone())
        }

        fn write_service_revision(&mut self, revision: u8) -> Result<(), FidoError> {
            self.selected.push(revision);
            Ok(())
        }

        fn write_control_point(&mut self, fragment: &[u8]) -> Result<(), FidoError> {
            self.written.push(fragment.to_vec());
            Ok(())
        }

        fn receive_status(&mut self, timeout: Duration) -> Result<Option<Vec<u8>>, FidoError> {
            let next = self.incoming.pop_front();
            if next.is_none() {
                std::thread::sleep(timeout.min(Duration::from_millis(1)));
            }
            Ok(next)
        }
    }

    pub fn frames(command: u8, data: &[u8], fragment: usize) -> Vec<Vec<u8>> {
        fragments(command, data, fragment).expect("fits")
    }

    pub fn channel(link: FakeLink) -> BleChannel<FakeLink> {
        BleChannel::open(link).expect("FIDO2 key")
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicBool;

    use super::fake::*;
    use super::*;

    fn short<'a>() -> Exchange<'a> {
        Exchange {
            timeout: Duration::from_millis(200),
            ..Exchange::default()
        }
    }

    fn pattern(len: usize) -> Vec<u8> {
        (0..len).map(|n| (n * 7 + 3) as u8).collect()
    }

    #[test]
    fn open_selects_fido2_and_reads_the_fragment_size() {
        let channel = channel(FakeLink::new(185));
        assert_eq!(channel.fragment_size(), 185);
        let link = channel.into_inner();
        assert_eq!(link.selected, [REVISION_FIDO2]);
        assert!(link.written.is_empty(), "no command before the selection");
    }

    #[test]
    fn a_key_without_the_fido2_revision_is_no_device_and_nothing_is_selected() {
        for revisions in [vec![0xC0], vec![0x80], Vec::new()] {
            let mut link = FakeLink::new(20);
            link.revisions = revisions.clone();
            match BleChannel::open(link) {
                Err(FidoError::NoDevice) => {}
                other => panic!("{revisions:?}: {:?}", other.err()),
            }
        }
    }

    #[test]
    fn the_control_point_length_is_checked_and_capped() {
        let mut link = FakeLink::new(0);
        link.length = vec![0x00, 19];
        assert!(matches!(
            BleChannel::open(link).err(),
            Some(FidoError::Protocol(_))
        ));
        let mut link = FakeLink::new(0);
        link.length = vec![0x02];
        assert!(matches!(
            BleChannel::open(link).err(),
            Some(FidoError::Protocol(_))
        ));
        assert_eq!(channel(FakeLink::new(20)).fragment_size(), 20);
        assert_eq!(channel(FakeLink::new(512)).fragment_size(), 512);
        assert_eq!(channel(FakeLink::new(1024)).fragment_size(), 512);
    }

    #[test]
    fn requests_are_fragmented_at_the_control_point_length() {
        for (fragment, len, expected) in [
            (20, 17, 1),
            (20, 18, 2),
            (20, 17 + 19 * 3, 4),
            (64, 61 + 63 * 3 + 1, 5),
            (185, 1000, 6),
            (512, 509, 1),
            (512, 510, 2),
        ] {
            let mut channel = channel(FakeLink::new(fragment));
            let data = pattern(len);
            channel.send(cmd::MSG, &data).expect("send");
            let link = channel.into_inner();
            assert_eq!(link.written.len(), expected, "{fragment}/{len}");
            assert!(
                link.written
                    .iter()
                    .all(|frame| frame.len() <= usize::from(fragment)),
                "{fragment}/{len}: no fragment over the length"
            );
            let first = &link.written[0];
            assert_eq!(first[0], cmd::MSG);
            assert_eq!(usize::from(u16::from_be_bytes([first[1], first[2]])), len);
            for (n, continuation) in link.written[1..].iter().enumerate() {
                assert_eq!(usize::from(continuation[0]), n, "{fragment}/{len}");
            }
            assert_eq!(link.messages(), [(cmd::MSG, data)], "{fragment}/{len}");
        }
    }

    #[test]
    fn replies_are_reassembled_at_several_fragment_sizes() {
        for fragment in [20usize, 23, 64, 185, 512] {
            for len in [1, 16, 17, 18, 100, 1200] {
                let reply = pattern(len);
                let link =
                    FakeLink::new(fragment as u16).answering(frames(cmd::MSG, &reply, fragment));
                let mut channel = channel(link);
                let got = channel.transact(cmd::MSG, &[0x04], short()).expect("reply");
                assert_eq!(got, reply, "{fragment}/{len}");
            }
        }
    }

    #[test]
    fn the_sequence_wraps_after_0x7f_both_ways() {
        // 17 bytes in the first fragment and 19 in each of 130 continuations.
        let data = pattern(17 + 19 * 130);
        let mut channel = channel(FakeLink::new(20).answering(frames(cmd::MSG, &data, 20)));
        let got = channel.transact(cmd::MSG, &data, short()).expect("reply");
        assert_eq!(got, data);
        let link = channel.into_inner();
        let sequences: Vec<u8> = link.written[1..].iter().map(|frame| frame[0]).collect();
        assert_eq!(sequences.len(), 130);
        assert_eq!(&sequences[126..], [126, 127, 0, 1]);
        assert_eq!(link.messages(), [(cmd::MSG, data)]);
    }

    #[test]
    fn a_request_over_the_length_field_is_refused_without_writing() {
        let mut channel = channel(FakeLink::new(512));
        let err = channel
            .send(cmd::MSG, &vec![0; MAX_MESSAGE + 1])
            .expect_err("too long");
        assert!(matches!(err, FidoError::Protocol(_)), "{err:?}");
        assert!(channel.into_inner().written.is_empty());
    }

    #[test]
    fn keepalives_reach_the_observer_and_one_inside_a_reply_is_skipped() {
        let reply = pattern(60);
        let mut own = frames(cmd::MSG, &reply, 20).into_iter();
        let mut script = vec![
            frames(cmd::KEEPALIVE, &[1], 20).remove(0),
            frames(cmd::KEEPALIVE, &[2], 20).remove(0),
        ];
        script.push(own.next().expect("init"));
        script.push(frames(cmd::KEEPALIVE, &[2], 20).remove(0));
        script.extend(own);
        let mut channel = channel(FakeLink::new(20).answering(script));
        let mut states = Vec::new();
        let mut observe = |state| states.push(state);

        let got = channel
            .transact(
                cmd::MSG,
                &[0x02],
                Exchange {
                    on_keepalive: Some(&mut observe),
                    ..short()
                },
            )
            .expect("reply");

        assert_eq!(got, reply);
        assert_eq!(
            states,
            [KeepAlive::Processing, KeepAlive::UserPresenceNeeded]
        );
    }

    #[test]
    fn a_stray_continuation_before_the_reply_is_ignored() {
        let mut script = vec![vec![0x05, 0xAA, 0xBB]];
        script.extend(frames(cmd::MSG, &[0x00, 0xA0], 20));
        let mut channel = channel(FakeLink::new(20).answering(script));
        let reply = channel.ctap2(0x04, &[], short()).expect("reply");
        assert_eq!(
            reply,
            CtapReply {
                status: 0,
                data: vec![0xA0]
            }
        );
    }

    #[test]
    fn a_gap_in_the_sequence_fails() {
        let mut script = frames(cmd::MSG, &pattern(100), 20);
        script.remove(2);
        let mut channel = channel(FakeLink::new(20).answering(script));
        let err = channel
            .transact(cmd::MSG, &[0x04], short())
            .expect_err("gap");
        assert!(
            matches!(&err, FidoError::Protocol(text) if text.contains("continuation")),
            "{err:?}"
        );
    }

    #[test]
    fn a_reply_that_stops_midway_fails_once_the_fragment_gap_passes() {
        let mut script = frames(cmd::MSG, &pattern(100), 20);
        script.truncate(2);
        let mut channel = channel(FakeLink::new(20).answering(script));
        let err = channel
            .transact(
                cmd::MSG,
                &[0x04],
                Exchange {
                    timeout: Duration::from_secs(10),
                    ..Exchange::default()
                },
            )
            .expect_err("cut off");
        assert_eq!(
            err,
            FidoError::Protocol("the reply stopped before its end".into())
        );
    }

    #[test]
    fn a_new_message_inside_a_reply_fails() {
        let mut script = frames(cmd::MSG, &pattern(100), 20);
        script.insert(1, frames(cmd::MSG, &[0], 20).remove(0));
        let mut channel = channel(FakeLink::new(20).answering(script));
        let err = channel
            .transact(cmd::MSG, &[0x04], short())
            .expect_err("interleaved");
        assert!(matches!(err, FidoError::Protocol(_)), "{err:?}");
    }

    #[test]
    fn an_error_frame_fails_the_exchange_with_its_code() {
        let mut channel = channel(FakeLink::new(20).answering(frames(cmd::ERROR, &[0x06], 20)));
        let err = channel
            .transact(cmd::MSG, &[0x04], short())
            .expect_err("busy");
        assert_eq!(err, FidoError::Protocol("BLE error 0x06".into()));
    }

    #[test]
    fn an_answer_to_another_command_fails() {
        let mut channel = channel(FakeLink::new(20).answering(frames(cmd::PING, &[1], 20)));
        let err = channel
            .transact(cmd::MSG, &[0x04], short())
            .expect_err("wrong answer");
        assert!(matches!(err, FidoError::Protocol(_)), "{err:?}");
    }

    #[test]
    fn ctap2_sends_msg_with_the_command_byte_and_splits_the_status() {
        let mut channel = channel(FakeLink::new(20).answering(frames(cmd::MSG, &[0x36], 20)));
        let reply = channel
            .ctap2(0x02, &[0xA1, 0x01, 0x02], short())
            .expect("reply");
        assert_eq!(reply.into_data(), Err(FidoError::PinRequired));
        assert_eq!(
            channel.into_inner().messages(),
            [(cmd::MSG, vec![0x02, 0xA1, 0x01, 0x02])]
        );
    }

    #[test]
    fn the_cancel_flag_sends_cancel_and_ends_with_cancelled() {
        let flag = AtomicBool::new(true);
        let mut channel = channel(FakeLink::new(20).answering(frames(cmd::MSG, &[0x2D], 20)));

        let err = channel
            .ctap2(
                0x01,
                &[0xA0],
                Exchange {
                    cancelled: Some(&flag),
                    ..short()
                },
            )
            .expect_err("cancelled");

        assert_eq!(err, FidoError::Cancelled);
        let link = channel.into_inner();
        assert_eq!(link.written.last(), Some(&vec![cmd::CANCEL, 0, 0]));
        assert_eq!(link.messages().len(), 2, "the request, then one CANCEL");
    }

    #[test]
    fn a_cancel_from_the_keepalive_observer_is_sent_once() {
        let flag = AtomicBool::new(false);
        let mut script = vec![
            frames(cmd::KEEPALIVE, &[2], 20).remove(0),
            frames(cmd::KEEPALIVE, &[2], 20).remove(0),
        ];
        script.extend(frames(cmd::MSG, &[0x2D], 20));
        let mut channel = channel(FakeLink::new(20).answering(script));
        let mut cancel = |_| flag.store(true, Ordering::Release);

        let err = channel
            .ctap2(
                0x02,
                &[0xA0],
                Exchange {
                    cancelled: Some(&flag),
                    on_keepalive: Some(&mut cancel),
                    ..short()
                },
            )
            .expect_err("cancelled");

        assert_eq!(err, FidoError::Cancelled);
        let cancels = channel
            .into_inner()
            .messages()
            .iter()
            .filter(|(command, _)| *command == cmd::CANCEL)
            .count();
        assert_eq!(cancels, 1);
    }

    #[test]
    fn a_silent_key_times_out_and_is_sent_cancel() {
        let mut channel = channel(FakeLink::new(20));
        let err = channel
            .ctap2(0x02, &[0xA0], short())
            .expect_err("silent key");
        assert_eq!(err, FidoError::Timeout);
        assert_eq!(
            channel.into_inner().written.last(),
            Some(&vec![cmd::CANCEL, 0, 0])
        );
    }
}
