//! CTAPHID framing (FIDO CTAP 2.1, section 11.2) over any 64-byte report transport.
//!
//! [`CtapHid`] owns one allocated channel of one device. A message is a command byte plus up to
//! [`MAX_MESSAGE`] bytes, split into one initialisation packet and up to 128 continuation
//! packets. While the authenticator works it sends KEEPALIVE packets; they are reported to the
//! caller so it can say "touch your key". Report contents are never logged.

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use crate::FidoError;

/// Bytes in one HID report.
pub const REPORT_SIZE: usize = 64;
/// The most data one message carries: 57 bytes in the initialisation packet plus 128
/// continuation packets of 59.
pub const MAX_MESSAGE: usize = 7609;

const INIT_DATA: usize = REPORT_SIZE - 7;
const CONT_DATA: usize = REPORT_SIZE - 5;
const MAX_SEQUENCE: u8 = 127;
const BROADCAST_CID: [u8; 4] = [0xFF; 4];

/// CTAPHID command bytes (bit 7 set marks an initialisation packet).
pub mod cmd {
    /// A raw U2F (CTAP1) message.
    pub const MSG: u8 = 0x83;
    pub const INIT: u8 = 0x86;
    pub const CBOR: u8 = 0x90;
    pub const CANCEL: u8 = 0x91;
    pub const KEEPALIVE: u8 = 0xBB;
    pub const ERROR: u8 = 0xBF;
}

/// One HID device that reads and writes whole reports.
pub trait HidIo {
    /// Sends one 64-byte report.
    fn write_report(&mut self, report: &[u8; REPORT_SIZE]) -> Result<(), FidoError>;
    /// The next report, or `None` when none arrived within `timeout`.
    fn read_report(&mut self, timeout: Duration) -> Result<Option<[u8; REPORT_SIZE]>, FidoError>;
}

/// What a KEEPALIVE packet says the authenticator is doing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeepAlive {
    Processing,
    /// The authenticator waits for the user to touch it.
    UserPresenceNeeded,
    Other(u8),
}

impl KeepAlive {
    pub(crate) fn from_status(status: u8) -> Self {
        match status {
            1 => Self::Processing,
            2 => Self::UserPresenceNeeded,
            other => Self::Other(other),
        }
    }
}

/// One step of [`CtapHid::poll`].
#[derive(Debug, PartialEq, Eq)]
pub enum Poll {
    /// Nothing for this channel arrived in time.
    Idle,
    KeepAlive(KeepAlive),
    /// A complete message of the channel.
    Message {
        cmd: u8,
        data: Vec<u8>,
    },
}

/// A CTAP2 response: the status byte and the CBOR after it.
#[derive(Debug, PartialEq, Eq)]
pub struct CtapReply {
    pub status: u8,
    pub data: Vec<u8>,
}

impl CtapReply {
    /// The CBOR of a successful reply, or the error the status stands for.
    pub fn into_data(self) -> Result<Vec<u8>, FidoError> {
        match self.status {
            0 => Ok(self.data),
            status => Err(FidoError::from_status(status)),
        }
    }
}

/// Limits and observers of one exchange.
pub struct Exchange<'a> {
    /// How long the authenticator may take in total, user touch included.
    pub timeout: Duration,
    /// When set to `true` the exchange sends CANCEL and ends with [`FidoError::Cancelled`].
    pub cancelled: Option<&'a AtomicBool>,
    pub on_keepalive: Option<&'a mut dyn FnMut(KeepAlive)>,
}

impl Default for Exchange<'_> {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(30),
            cancelled: None,
            on_keepalive: None,
        }
    }
}

const POLL_SLICE: Duration = Duration::from_millis(100);
/// How long a device may take between the packets of one message.
const PACKET_GAP: Duration = Duration::from_secs(1);
/// How long a cancelled exchange waits for the authenticator to answer the CANCEL.
const CANCEL_GRACE: Duration = Duration::from_secs(2);
const INIT_TIMEOUT: Duration = Duration::from_secs(3);
/// The INIT capability bit of a device that takes CTAP2 (CBOR) commands.
const CAPABILITY_CBOR: u8 = 0x04;

/// A CTAPHID channel on one device.
pub struct CtapHid<T> {
    io: T,
    cid: [u8; 4],
    /// The capability byte of the INIT answer.
    capabilities: u8,
}

impl<T: HidIo> CtapHid<T> {
    /// Allocates a channel with an INIT on the broadcast channel.
    pub fn open(io: T) -> Result<Self, FidoError> {
        let mut nonce = [0u8; 8];
        getrandom::fill(&mut nonce)
            .map_err(|err| FidoError::Backend(format!("no random nonce: {err}")))?;
        Self::open_with_nonce(io, nonce)
    }

    fn open_with_nonce(io: T, nonce: [u8; 8]) -> Result<Self, FidoError> {
        let mut channel = Self {
            io,
            cid: BROADCAST_CID,
            capabilities: 0,
        };
        channel.send(cmd::INIT, &nonce)?;
        let deadline = Instant::now() + INIT_TIMEOUT;
        while let Some(wait) = deadline.checked_duration_since(Instant::now()) {
            let Some(report) = channel.io.read_report(wait.min(POLL_SLICE))? else {
                continue;
            };
            let Packet::Init {
                cid: BROADCAST_CID,
                cmd: cmd::INIT,
                len,
                data,
            } = Packet::parse(&report)
            else {
                continue;
            };
            // The answer to another application's INIT carries another nonce.
            if len < 17 || data.len() < 17 || data[..8] != nonce {
                continue;
            }
            channel.cid = [data[8], data[9], data[10], data[11]];
            channel.capabilities = data[16];
            return Ok(channel);
        }
        Err(FidoError::Timeout)
    }

    /// A channel of a CTAP2 device that already has `cid`, for tests and for devices set up
    /// elsewhere.
    pub fn with_channel(io: T, cid: [u8; 4]) -> Self {
        Self {
            io,
            cid,
            capabilities: CAPABILITY_CBOR,
        }
    }

    /// Whether the device takes CTAP2 commands; one that does not speaks only U2F
    /// ([`crate::u2f`]).
    pub fn supports_ctap2(&self) -> bool {
        self.capabilities & CAPABILITY_CBOR != 0
    }

    /// Hands the device back.
    pub fn into_inner(self) -> T {
        self.io
    }

    /// Sends one message.
    pub fn send(&mut self, command: u8, data: &[u8]) -> Result<(), FidoError> {
        if data.len() > MAX_MESSAGE {
            return Err(FidoError::Protocol(format!(
                "a request of {} bytes exceeds the {MAX_MESSAGE} byte limit",
                data.len()
            )));
        }
        let len = u16::try_from(data.len()).expect("MAX_MESSAGE fits in 16 bits");
        let mut report = [0u8; REPORT_SIZE];
        report[..4].copy_from_slice(&self.cid);
        report[4] = command;
        report[5..7].copy_from_slice(&len.to_be_bytes());
        let first = data.len().min(INIT_DATA);
        report[7..7 + first].copy_from_slice(&data[..first]);
        self.io.write_report(&report)?;
        for (sequence, chunk) in data[first..].chunks(CONT_DATA).enumerate() {
            let mut report = [0u8; REPORT_SIZE];
            report[..4].copy_from_slice(&self.cid);
            report[4] = u8::try_from(sequence).expect("at most 128 continuation packets");
            report[5..5 + chunk.len()].copy_from_slice(chunk);
            self.io.write_report(&report)?;
        }
        Ok(())
    }

    /// Asks the authenticator to abandon what it is doing; it answers the pending request.
    pub fn cancel(&mut self) -> Result<(), FidoError> {
        self.send(cmd::CANCEL, &[])
    }

    /// Waits up to `wait` for the next message or KEEPALIVE of the channel. Packets of other
    /// channels are ignored.
    pub fn poll(&mut self, wait: Duration) -> Result<Poll, FidoError> {
        let Some(report) = self.io.read_report(wait)? else {
            return Ok(Poll::Idle);
        };
        match Packet::parse(&report) {
            Packet::Init { cid, .. } if cid != self.cid => Ok(Poll::Idle),
            Packet::Init {
                cmd: cmd::KEEPALIVE,
                data,
                ..
            } => Ok(Poll::KeepAlive(KeepAlive::from_status(
                data.first().copied().unwrap_or(0),
            ))),
            Packet::Init {
                cmd: cmd::ERROR,
                data,
                ..
            } => Err(FidoError::Protocol(format!(
                "CTAPHID error 0x{:02x}",
                data.first().copied().unwrap_or(0)
            ))),
            Packet::Init { cmd, len, data, .. } => self.assemble(cmd, len, data),
            Packet::Continuation { .. } => Ok(Poll::Idle),
        }
    }

    fn assemble(&mut self, command: u8, len: usize, first: &[u8]) -> Result<Poll, FidoError> {
        if len > MAX_MESSAGE {
            return Err(FidoError::Protocol(format!(
                "a reply of {len} bytes exceeds the {MAX_MESSAGE} byte limit"
            )));
        }
        let mut data = Vec::with_capacity(len);
        data.extend_from_slice(&first[..first.len().min(len)]);
        let mut next_sequence = 0u8;
        let mut deadline = Instant::now() + PACKET_GAP;
        while data.len() < len {
            let wait = deadline
                .checked_duration_since(Instant::now())
                .ok_or_else(|| FidoError::Protocol("the reply stopped before its end".into()))?;
            let Some(report) = self.io.read_report(wait)? else {
                continue;
            };
            match Packet::parse(&report) {
                Packet::Init { cid, .. } | Packet::Continuation { cid, .. } if cid != self.cid => {}
                // A KEEPALIVE between the packets of a reply does not end it.
                Packet::Init {
                    cmd: cmd::KEEPALIVE,
                    ..
                } => {}
                Packet::Init { .. } => {
                    return Err(FidoError::Protocol(
                        "a new message began inside a reply".into(),
                    ));
                }
                Packet::Continuation {
                    sequence,
                    data: chunk,
                    ..
                } => {
                    if sequence != next_sequence || sequence > MAX_SEQUENCE {
                        return Err(FidoError::Protocol(format!(
                            "continuation packet {sequence} where {next_sequence} was due"
                        )));
                    }
                    next_sequence += 1;
                    let missing = len - data.len();
                    data.extend_from_slice(&chunk[..chunk.len().min(missing)]);
                    deadline = Instant::now() + PACKET_GAP;
                }
            }
        }
        Ok(Poll::Message { cmd: command, data })
    }

    /// Sends `command` and waits for the answer of the same command.
    pub fn transact(
        &mut self,
        command: u8,
        data: &[u8],
        mut exchange: Exchange<'_>,
    ) -> Result<Vec<u8>, FidoError> {
        self.send(command, data)?;
        self.await_message(command, &mut exchange)
    }

    /// Waits for the answer of `command` that was already sent.
    pub fn await_message(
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
            match self.poll(remaining.min(POLL_SLICE))? {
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

    /// Sends a CTAP2 command byte with its CBOR parameters and returns the status byte plus
    /// the CBOR of the response.
    pub fn ctap2(
        &mut self,
        ctap_command: u8,
        cbor: &[u8],
        exchange: Exchange<'_>,
    ) -> Result<CtapReply, FidoError> {
        let mut request = Vec::with_capacity(1 + cbor.len());
        request.push(ctap_command);
        request.extend_from_slice(cbor);
        let reply = self.transact(cmd::CBOR, &request, exchange)?;
        CtapReply::split(reply)
    }
}

impl CtapReply {
    /// Splits the data of a CBOR answer into its status byte and the CBOR after it.
    pub fn split(mut message: Vec<u8>) -> Result<Self, FidoError> {
        if message.is_empty() {
            return Err(FidoError::Protocol("an empty CTAP2 response".into()));
        }
        let status = message.remove(0);
        Ok(Self {
            status,
            data: message,
        })
    }
}

enum Packet<'a> {
    Init {
        cid: [u8; 4],
        cmd: u8,
        len: usize,
        data: &'a [u8],
    },
    Continuation {
        cid: [u8; 4],
        sequence: u8,
        data: &'a [u8],
    },
}

impl<'a> Packet<'a> {
    fn parse(report: &'a [u8; REPORT_SIZE]) -> Self {
        let cid = [report[0], report[1], report[2], report[3]];
        if report[4] & 0x80 != 0 {
            Packet::Init {
                cid,
                cmd: report[4],
                len: usize::from(u16::from_be_bytes([report[5], report[6]])),
                data: &report[7..],
            }
        } else {
            Packet::Continuation {
                cid,
                sequence: report[4],
                data: &report[5..],
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod fake {
    use std::collections::VecDeque;

    use super::*;

    /// A scripted device: records every written report and replays queued reports.
    #[derive(Default)]
    pub struct FakeDevice {
        pub written: Vec<[u8; REPORT_SIZE]>,
        pub incoming: VecDeque<[u8; REPORT_SIZE]>,
    }

    impl HidIo for FakeDevice {
        fn write_report(&mut self, report: &[u8; REPORT_SIZE]) -> Result<(), FidoError> {
            self.written.push(*report);
            Ok(())
        }

        fn read_report(
            &mut self,
            _timeout: Duration,
        ) -> Result<Option<[u8; REPORT_SIZE]>, FidoError> {
            Ok(self.incoming.pop_front())
        }
    }

    pub const CID: [u8; 4] = [1, 2, 3, 4];

    /// The packets of one message on `cid`.
    pub fn packets(cid: [u8; 4], command: u8, data: &[u8]) -> Vec<[u8; REPORT_SIZE]> {
        let mut out = Vec::new();
        let mut first = [0u8; REPORT_SIZE];
        first[..4].copy_from_slice(&cid);
        first[4] = command;
        first[5..7].copy_from_slice(&(data.len() as u16).to_be_bytes());
        let head = data.len().min(INIT_DATA);
        first[7..7 + head].copy_from_slice(&data[..head]);
        out.push(first);
        for (n, chunk) in data[head..].chunks(CONT_DATA).enumerate() {
            let mut packet = [0u8; REPORT_SIZE];
            packet[..4].copy_from_slice(&cid);
            packet[4] = n as u8;
            packet[5..5 + chunk.len()].copy_from_slice(chunk);
            out.push(packet);
        }
        out
    }

    pub fn keepalive(cid: [u8; 4], status: u8) -> [u8; REPORT_SIZE] {
        packets(cid, cmd::KEEPALIVE, &[status])[0]
    }

    pub fn channel(incoming: Vec<[u8; REPORT_SIZE]>) -> CtapHid<FakeDevice> {
        CtapHid::with_channel(
            FakeDevice {
                written: Vec::new(),
                incoming: incoming.into(),
            },
            CID,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::fake::*;
    use super::*;

    fn short<'a>() -> Exchange<'a> {
        Exchange {
            timeout: Duration::from_millis(200),
            ..Exchange::default()
        }
    }

    #[test]
    fn a_200_byte_request_is_one_init_and_three_continuation_packets() {
        let mut device = channel(Vec::new());
        let request: Vec<u8> = (0..200u32).map(|n| n as u8).collect();

        device.send(cmd::CBOR, &request).expect("send");

        let written = device.into_inner().written;
        assert_eq!(written.len(), 4);
        assert_eq!(&written[0][..7], &[1, 2, 3, 4, cmd::CBOR, 0, 200]);
        assert_eq!(&written[0][7..], &request[..57]);
        for (n, packet) in written[1..].iter().enumerate() {
            assert_eq!(&packet[..5], &[1, 2, 3, 4, n as u8], "packet {n}");
        }
        assert_eq!(&written[1][5..], &request[57..116]);
        assert_eq!(&written[2][5..], &request[116..175]);
        assert_eq!(&written[3][5..30], &request[175..200]);
        assert!(
            written[3][30..].iter().all(|&byte| byte == 0),
            "zero padded"
        );
    }

    #[test]
    fn a_request_over_the_message_limit_is_refused_without_writing() {
        let mut device = channel(Vec::new());
        let err = device
            .send(cmd::CBOR, &vec![0; MAX_MESSAGE + 1])
            .expect_err("too long");
        assert!(matches!(err, FidoError::Protocol(_)), "{err:?}");
        assert!(device.into_inner().written.is_empty());

        let mut device = channel(Vec::new());
        device
            .send(cmd::CBOR, &vec![0; MAX_MESSAGE])
            .expect("the limit itself fits");
        assert_eq!(device.into_inner().written.len(), 1 + 128);
    }

    #[test]
    fn a_reply_interleaved_with_keepalives_and_foreign_packets_is_reassembled() {
        let reply: Vec<u8> = (0..150u32).map(|n| (n * 7) as u8).collect();
        let mut script = vec![
            keepalive(CID, 1),
            keepalive([9, 9, 9, 9], 2),
            keepalive(CID, 2),
        ];
        let mut own = packets(CID, cmd::CBOR, &reply).into_iter();
        script.push(own.next().expect("init"));
        script.push(keepalive(CID, 1));
        script.extend(packets([7, 7, 7, 7], cmd::CBOR, &[1, 2, 3]));
        script.extend(own);
        let mut device = channel(script);
        let mut states = Vec::new();
        let mut observe = |state: KeepAlive| states.push(state);

        let got = device
            .transact(
                cmd::CBOR,
                &[0x04],
                Exchange {
                    on_keepalive: Some(&mut observe),
                    ..short()
                },
            )
            .expect("reply");

        assert_eq!(got, reply);
        assert_eq!(
            states,
            [KeepAlive::Processing, KeepAlive::UserPresenceNeeded],
            "a keepalive inside the reply is skipped, foreign ones are not ours"
        );
    }

    #[test]
    fn a_reply_on_another_channel_is_ignored_until_the_deadline() {
        let mut device = channel(packets([5, 5, 5, 5], cmd::CBOR, &[0, 1, 2]));

        let err = device
            .transact(cmd::CBOR, &[0x04], short())
            .expect_err("nothing for this channel");

        assert_eq!(err, FidoError::Timeout);
        let written = device.into_inner().written;
        assert_eq!(written.last().expect("cancel")[4], cmd::CANCEL);
    }

    #[test]
    fn a_gap_in_the_continuation_sequence_fails() {
        let reply = vec![0xAB; 150];
        let mut script = packets(CID, cmd::CBOR, &reply);
        script.remove(1);
        let mut device = channel(script);

        let err = device
            .transact(cmd::CBOR, &[0x04], short())
            .expect_err("sequence gap");

        assert!(
            matches!(&err, FidoError::Protocol(text) if text.contains("continuation")),
            "{err:?}"
        );
    }

    #[test]
    fn a_reply_longer_than_the_limit_is_refused() {
        let mut oversize = packets(CID, cmd::CBOR, &[0]);
        oversize[0][5..7].copy_from_slice(&((MAX_MESSAGE + 1) as u16).to_be_bytes());
        let mut device = channel(oversize);

        let err = device
            .transact(cmd::CBOR, &[0x04], short())
            .expect_err("oversize");

        assert!(matches!(err, FidoError::Protocol(_)), "{err:?}");
    }

    #[test]
    fn a_ctaphid_error_packet_fails_the_exchange() {
        let mut device = channel(packets(CID, cmd::ERROR, &[0x06]));
        let err = device
            .transact(cmd::CBOR, &[0x04], short())
            .expect_err("busy");
        assert_eq!(
            err,
            FidoError::Protocol("CTAPHID error 0x06".into()),
            "only the code is reported"
        );
    }

    #[test]
    fn ctap2_splits_the_status_from_the_cbor() {
        let mut device = channel(packets(CID, cmd::CBOR, &[0x00, 0xA0]));
        let reply = device.ctap2(0x04, &[], short()).expect("reply");
        assert_eq!(
            reply,
            CtapReply {
                status: 0,
                data: vec![0xA0]
            }
        );
        let written = device.into_inner().written;
        assert_eq!(
            &written[0][7..8],
            &[0x04],
            "the command byte leads the request"
        );

        let mut device = channel(packets(CID, cmd::CBOR, &[0x36]));
        let reply = device.ctap2(0x04, &[], short()).expect("reply");
        assert_eq!(reply.into_data(), Err(FidoError::PinRequired));
    }

    #[test]
    fn the_cancel_flag_sends_cancel_and_ends_with_cancelled() {
        let flag = AtomicBool::new(true);
        let mut device = channel(packets(CID, cmd::CBOR, &[0x2D]));

        let err = device
            .transact(
                cmd::CBOR,
                &[0x01],
                Exchange {
                    cancelled: Some(&flag),
                    ..short()
                },
            )
            .expect_err("cancelled");

        assert_eq!(err, FidoError::Cancelled);
        let written = device.into_inner().written;
        assert_eq!(written.len(), 2);
        assert_eq!(&written[1][4..7], &[cmd::CANCEL, 0, 0]);
    }

    #[test]
    fn open_takes_the_channel_from_the_matching_init_answer() {
        let nonce = [1, 2, 3, 4, 5, 6, 7, 8];
        let answer = |nonce: [u8; 8], cid: [u8; 4], capabilities: u8| {
            let mut data = nonce.to_vec();
            data.extend_from_slice(&cid);
            data.extend_from_slice(&[2, 1, 0, 0, capabilities]);
            packets(BROADCAST_CID, cmd::INIT, &data)[0]
        };
        let open = |capabilities| {
            let device = FakeDevice {
                written: Vec::new(),
                incoming: [
                    answer([8; 8], [0xAA; 4], 5),
                    answer(nonce, [0xDE, 0xAD, 0xBE, 0xEF], capabilities),
                ]
                .into(),
            };
            CtapHid::open_with_nonce(device, nonce).expect("init")
        };

        let channel = open(5);

        assert_eq!(channel.cid, [0xDE, 0xAD, 0xBE, 0xEF]);
        assert!(channel.supports_ctap2(), "wink and CBOR");
        assert!(!open(1).supports_ctap2(), "wink only: a U2F key");
        let written = channel.into_inner().written;
        assert_eq!(&written[0][..5], &[0xFF, 0xFF, 0xFF, 0xFF, cmd::INIT]);
        assert_eq!(&written[0][7..15], &nonce);
    }
}
