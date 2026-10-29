//! Decoding of the two smart card calls that carry reader names followed by more data,
//! `Connect` and `GetStatusChange`, honouring the NDR counts of the names.
//!
//! IronRDP reads an NDR string up to its first NUL and ignores the count the string came with.
//! Windows servers send one terminator, so that works there; xrdp counts and sends two, so for a
//! name of odd length IronRDP loses its place and fails the whole call (the server then waits
//! for an answer forever). These two calls are decoded here instead; every other message still
//! goes to IronRDP. Every length is checked against the message before it is used, and at most
//! [`MAX_READER_STATES`] reader states are read.

use ironrdp_core::{
    DecodeError, DecodeResult, ReadCursor, invalid_field_err, not_enough_bytes_err,
};
use ironrdp_pdu::utils::CharacterSet;
use ironrdp_rdpdr::pdu::efs::{DeviceControlRequest, DeviceIoRequest, MajorFunction};
use ironrdp_rdpdr::pdu::esc::{
    CardProtocol, CardStateFlags, ConnectCall, ConnectCommon, GetStatusChangeCall, ReaderState,
    ReaderStateCommonCall, ScardCall, ScardContext, ScardIoCtlCode,
};
use ironrdp_rdpdr::pdu::{Component, PacketId, SharedHeader};

use super::{MAX_READER_STATES, SMARTCARD_DEVICE_ID};

/// The call in `payload` when it is a `Connect` or `GetStatusChange` for the smart card
/// device; `None` leaves the message to IronRDP.
pub(crate) fn lenient_call(
    payload: &[u8],
) -> Option<DecodeResult<(DeviceControlRequest<ScardIoCtlCode>, ScardCall)>> {
    let mut src = ReadCursor::new(payload);
    let header = SharedHeader::decode(&mut src).ok()?;
    if !matches!(
        (header.component, header.packet_id),
        (Component::RdpdrCtypCore, PacketId::CoreDeviceIoRequest)
    ) {
        return None;
    }
    let io = DeviceIoRequest::decode(&mut src).ok()?;
    if io.device_id != SMARTCARD_DEVICE_ID
        || !matches!(io.major_function, MajorFunction::DeviceControl)
    {
        return None;
    }
    let req = DeviceControlRequest::<ScardIoCtlCode>::decode(io, &mut src).ok()?;
    let (charset, connect) = match req.io_control_code {
        ScardIoCtlCode::ConnectA => (CharacterSet::Ansi, true),
        ScardIoCtlCode::ConnectW => (CharacterSet::Unicode, true),
        ScardIoCtlCode::GetStatusChangeA => (CharacterSet::Ansi, false),
        ScardIoCtlCode::GetStatusChangeW => (CharacterSet::Unicode, false),
        _ => return None,
    };
    let call = Ndr::new(src).and_then(|mut ndr| {
        Ok(if connect {
            ScardCall::ConnectCall(ndr.connect(charset)?)
        } else {
            ScardCall::GetStatusChangeCall(ndr.status_change(charset)?)
        })
    });
    Some(call.map(|call| (req, call)))
}

fn invalid(field: &'static str, reason: &'static str) -> DecodeError {
    invalid_field_err("NDR", field, reason, None)
}

/// A reader over the NDR body of one call (after the RPCE headers).
struct Ndr<'a> {
    src: ReadCursor<'a>,
    /// Where the body starts: NDR aligns relative to it.
    start: usize,
}

impl<'a> Ndr<'a> {
    /// Skips the RPCE stream and type headers (MS-RPCE 2.2.6.1, 2.2.6.2).
    fn new(src: ReadCursor<'a>) -> DecodeResult<Self> {
        let mut ndr = Self { src, start: 0 };
        ndr.need(16)?;
        let version = ndr.src.read_u8();
        let endianness = ndr.src.read_u8();
        if version != 1 || endianness != 0x10 {
            return Err(invalid("stream header", "not version 1 little endian"));
        }
        ndr.src.advance(14);
        ndr.start = ndr.src.pos();
        Ok(ndr)
    }

    fn need(&self, bytes: usize) -> DecodeResult<()> {
        if self.src.len() < bytes {
            return Err(not_enough_bytes_err(
                "NDR",
                self.src.len(),
                bytes,
                Some(self.src.pos()),
            ));
        }
        Ok(())
    }

    fn u32(&mut self) -> DecodeResult<u32> {
        self.need(4)?;
        Ok(self.src.read_u32())
    }

    fn align(&mut self) -> DecodeResult<()> {
        let pad = (4 - (self.src.pos() - self.start) % 4) % 4;
        self.need(pad)?;
        self.src.advance(pad);
        Ok(())
    }

    /// A context as the call carries it inline: its length (only the 4 bytes this client hands
    /// out) and a pointer to the value.
    fn context_ref(&mut self) -> DecodeResult<()> {
        let length = self.u32()?;
        let pointer = self.u32()?;
        if length != 4 || pointer == 0 {
            return Err(invalid("context", "not a 4-byte context"));
        }
        Ok(())
    }

    fn context_value(&mut self) -> DecodeResult<ScardContext> {
        if self.u32()? != 4 {
            return Err(invalid("context", "not a 4-byte context"));
        }
        Ok(ScardContext::new(self.u32()?))
    }

    /// A conformant varying string: as many characters as its count says, cut at the first
    /// NUL.
    fn string(&mut self, charset: CharacterSet) -> DecodeResult<String> {
        let _max = self.u32()?;
        let offset = self.u32()?;
        let count = usize::try_from(self.u32()?).map_err(|_| invalid("string", "too long"))?;
        if offset != 0 {
            return Err(invalid("string", "offset is not 0"));
        }
        let width = if charset == CharacterSet::Unicode {
            2
        } else {
            1
        };
        let bytes = count
            .checked_mul(width)
            .ok_or_else(|| invalid("string", "too long"))?;
        self.need(bytes)?;
        let raw = self.src.read_slice(bytes);
        let text = if charset == CharacterSet::Unicode {
            let units: Vec<u16> = raw
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| u16::from_le_bytes(*pair))
                .take_while(|unit| *unit != 0)
                .collect();
            String::from_utf16_lossy(&units)
        } else {
            let end = raw.iter().position(|byte| *byte == 0).unwrap_or(raw.len());
            String::from_utf8_lossy(&raw[..end]).into_owned()
        };
        self.align()?;
        Ok(text)
    }

    /// `ConnectA_Call` / `ConnectW_Call` (MS-RDPESC 2.2.2.13, 2.2.2.14).
    fn connect(&mut self, charset: CharacterSet) -> DecodeResult<ConnectCall> {
        let reader_pointer = self.u32()?;
        self.context_ref()?;
        let share_mode = self.u32()?;
        let preferred_protocols = CardProtocol::from_bits_retain(self.u32()?);
        if reader_pointer == 0 {
            return Err(invalid("connect", "no reader name"));
        }
        let reader = self.string(charset)?;
        let context = self.context_value()?;
        Ok(ConnectCall {
            reader,
            common: ConnectCommon {
                context,
                share_mode,
                preferred_protocols,
            },
        })
    }

    /// `GetStatusChangeA_Call` / `GetStatusChangeW_Call` (MS-RDPESC 2.2.2.11, 2.2.2.12). More
    /// than [`MAX_READER_STATES`] readers are not read: the call comes back with one blank
    /// state too many, which the handler refuses.
    fn status_change(&mut self, charset: CharacterSet) -> DecodeResult<GetStatusChangeCall> {
        self.context_ref()?;
        let timeout = self.u32()?;
        let count = self.u32()?;
        let states_ptr = self.u32()?;
        let context = self.context_value()?;
        let call = |states| GetStatusChangeCall {
            context,
            timeout,
            states_ptr_length: count,
            states_ptr,
            states_length: count,
            states,
        };
        let readers = usize::try_from(count).unwrap_or(usize::MAX);
        if readers > MAX_READER_STATES {
            let blank = ReaderState {
                reader: String::new(),
                common: common_state(0, 0, 0, [0; 36]),
            };
            return Ok(call(vec![blank; MAX_READER_STATES + 1]));
        }
        if readers == 0 || states_ptr == 0 {
            return Ok(call(Vec::new()));
        }
        if usize::try_from(self.u32()?).ok() != Some(readers) {
            return Err(invalid("reader states", "count mismatch"));
        }
        let mut states = Vec::with_capacity(readers);
        let mut named = Vec::with_capacity(readers);
        for _ in 0..readers {
            named.push(self.u32()? != 0);
            // dwCurrentState, dwEventState, cbAtr, rgbAtr[36]
            self.need(48)?;
            let current = self.src.read_u32();
            let event = self.src.read_u32();
            let atr_length = self.src.read_u32();
            let atr = self.src.read_array::<36>();
            states.push(ReaderState {
                reader: String::new(),
                common: common_state(current, event, atr_length, atr),
            });
        }
        for (state, named) in states.iter_mut().zip(named) {
            if named {
                state.reader = self.string(charset)?;
            }
        }
        Ok(call(states))
    }
}

fn common_state(current: u32, event: u32, atr_length: u32, atr: [u8; 36]) -> ReaderStateCommonCall {
    ReaderStateCommonCall {
        current_state: CardStateFlags::from_bits_retain(current),
        event_state: CardStateFlags::from_bits_retain(event),
        atr_length,
        atr,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const READER: &str = "Virtual PCD 00 00";

    /// An RDPDR device control IRP for the smart card with an NDR body, as xrdp 0.9.24 builds
    /// it (`sesman/chansrv/smartcard.c`: names counted and sent with two NULs).
    fn irp(ioctl: u32, body: &[u8]) -> Vec<u8> {
        let mut irp = Vec::new();
        for word in [0x4952_4472, SMARTCARD_DEVICE_ID, 0, 7, 0x0E, 0, 2048] {
            irp.extend_from_slice(&u32::to_le_bytes(word));
        }
        let input = u32::try_from(16 + body.len()).expect("length");
        irp.extend_from_slice(&input.to_le_bytes());
        irp.extend_from_slice(&ioctl.to_le_bytes());
        irp.extend_from_slice(&[0; 20]);
        irp.extend_from_slice(&0x0008_1001u32.to_le_bytes());
        irp.extend_from_slice(&0xCCCC_CCCCu32.to_le_bytes());
        let object = u32::try_from(body.len()).expect("length");
        irp.extend_from_slice(&object.to_le_bytes());
        irp.extend_from_slice(&0u32.to_le_bytes());
        irp.extend_from_slice(body);
        irp
    }

    struct Body(Vec<u8>);

    impl Body {
        fn u32(mut self, value: u32) -> Self {
            self.0.extend_from_slice(&value.to_le_bytes());
            self
        }

        /// A wide name the way xrdp writes it.
        fn xrdp_name(mut self, name: &str) -> Self {
            let chars = u32::try_from(name.len()).expect("length") + 2;
            self = self.u32(chars).u32(0).u32(chars);
            for unit in name.encode_utf16().chain([0, 0]) {
                self.0.extend_from_slice(&unit.to_le_bytes());
            }
            while !self.0.len().is_multiple_of(4) {
                self.0.push(0);
            }
            self
        }
    }

    fn connect_body() -> Vec<u8> {
        Body(Vec::new())
            .u32(0x0002_0000)
            .u32(4)
            .u32(0x0002_0004)
            .u32(2)
            .u32(3)
            .xrdp_name(READER)
            .u32(4)
            .u32(9)
            .u32(0)
            .0
    }

    /// Acceptance of the workaround: IronRDP fails xrdp's `ConnectW` for an odd-length name;
    /// this decoder reads it.
    #[test]
    fn xrdps_connect_with_two_terminators_decodes() {
        let payload = irp(0x0009_00B0, &connect_body());
        let mut src = ReadCursor::new(&payload[56..]);
        assert!(
            ConnectCall::decode(&mut src, Some(CharacterSet::Unicode)).is_err(),
            "IronRDP still misreads it; drop this workaround when it does not"
        );

        let (req, call) = lenient_call(&payload).expect("ours").expect("decoded");
        assert_eq!(req.header.completion_id, 7);
        let ScardCall::ConnectCall(call) = call else {
            panic!("{call:?}");
        };
        assert_eq!(call.reader, READER);
        assert_eq!(call.common.context.value(), 9);
        assert_eq!(call.common.share_mode, 2);
        assert_eq!(call.common.preferred_protocols.bits(), 3);
    }

    #[test]
    fn xrdps_status_change_for_two_readers_decodes() {
        let mut body = Body(Vec::new())
            .u32(4)
            .u32(0x0002_0000)
            .u32(u32::MAX)
            .u32(2)
            .u32(0x0002_0004)
            .u32(4)
            .u32(9)
            .u32(2);
        for (pointer, current) in [(0x0002_0008, 0x20), (0x0002_000C, 0x10)] {
            body = body.u32(pointer).u32(current).u32(0).u32(0);
            body.0.extend_from_slice(&[0; 36]);
        }
        let body = body.xrdp_name(READER).xrdp_name(r"\\?PnP?\Notification").0;
        let (_, call) = lenient_call(&irp(0x0009_00A4, &body))
            .expect("ours")
            .expect("decoded");
        let ScardCall::GetStatusChangeCall(call) = call else {
            panic!("{call:?}");
        };
        assert_eq!(call.timeout, u32::MAX);
        let names: Vec<_> = call.states.iter().map(|s| s.reader.as_str()).collect();
        assert_eq!(names, [READER, r"\\?PnP?\Notification"]);
        assert_eq!(call.states[0].common.current_state.bits(), 0x20);
    }

    #[test]
    fn short_or_oversized_messages_are_refused_without_reading_past_the_end() {
        let payload = irp(0x0009_00B0, &connect_body());
        // xrdp ends the call with 4 bytes nothing reads; any cut before them fails.
        for cut in 56..payload.len() - 4 {
            assert!(matches!(lenient_call(&payload[..cut]), None | Some(Err(_))));
        }
        let mut huge = Body(Vec::new())
            .u32(0x0002_0000)
            .u32(4)
            .u32(0x0002_0004)
            .u32(2)
            .u32(3)
            .u32(u32::MAX)
            .u32(0)
            .u32(u32::MAX)
            .0;
        huge.extend_from_slice(&[0x41; 64]);
        assert!(
            lenient_call(&irp(0x0009_00B0, &huge))
                .expect("ours")
                .is_err()
        );

        let many = Body(Vec::new())
            .u32(4)
            .u32(0x0002_0000)
            .u32(0)
            .u32(u32::MAX)
            .u32(0x0002_0004)
            .u32(4)
            .u32(9)
            .0;
        let (_, call) = lenient_call(&irp(0x0009_00A4, &many))
            .expect("ours")
            .expect("decoded");
        let ScardCall::GetStatusChangeCall(call) = call else {
            panic!("{call:?}");
        };
        assert_eq!(
            call.states.len(),
            MAX_READER_STATES + 1,
            "bounded, then refused"
        );
    }

    #[test]
    fn other_messages_are_left_to_ironrdp() {
        // Transmit, and a connect for the drive's device id.
        assert!(lenient_call(&irp(0x0009_00D0, &connect_body())).is_none());
        let mut drive = irp(0x0009_00B0, &connect_body());
        drive[4..8].copy_from_slice(&1u32.to_le_bytes());
        assert!(lenient_call(&drive).is_none());
    }
}
