//! `rdp_smartcard_decode` target: the smart card IOCTL payloads an RDP server controls, through
//! `lenient_call` of transitus-rdp (`channels/smartcard/decode.rs`, Telnet support / step 12, compiled
//! in as [`crate::rdp_smartcard::decode`]): the `Connect` and `GetStatusChange` calls it decodes
//! itself so xrdp's counted names work; every other message goes to IronRDP.
//!
//! Input layout: byte 0 selects the mode.
//!
//! | byte 0 | meaning |
//! |--------|---------|
//! | bit 0 set | the rest is the whole RDPDR payload (shared header, device IO request, device control request, RPCE headers, NDR body) |
//! | bit 0 clear | the rest is the NDR body; the harness wraps it in the headers of an RDPDR device control IRP ([`wrap`]), the IOCTL and device chosen by bits 1-3 (`IOCTLS`) |
//!
//! Invariants asserted (a failure is a defect in `decode.rs`, never in the harness):
//!
//! - nothing panics or reads past the payload; decoding twice gives the same result;
//! - a wrapped Connect / GetStatusChange for the smart card device is always claimed (`Some`),
//!   any other IOCTL or device id is left to IronRDP (`None`);
//! - a decoded call is the call its IOCTL names, for the smart card device;
//! - a status change holds at most `MAX_READER_STATES + 1` states (one more than the limit means
//!   "refused"), and then its count really is above the limit;
//! - decoded names are no longer than the payload can hold.
//!
//! Seeds in `fuzz/corpus/rdp_smartcard_decode/` come from `seeds_protocols.rs` (the bodies of the
//! unit tests in `decode.rs`).

use ironrdp_rdpdr::pdu::esc::{ScardCall, ScardIoCtlCode};

use crate::rdp_smartcard::decode::lenient_call;
use crate::rdp_smartcard::{MAX_READER_STATES, SMARTCARD_DEVICE_ID};

/// What a wrapped input asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Expect {
    Connect,
    StatusChange,
    /// Left to IronRDP.
    Unclaimed,
}

/// What bits 1-3 of byte 0 select: IOCTL code (MS-RDPESC 2.2.2), device id and the verdict.
/// `Transmit` is not decoded here, and a call for the drive device (id 1) is not ours either.
const IOCTLS: [(u32, u32, Expect); 8] = [
    (0x0009_00AC, SMARTCARD_DEVICE_ID, Expect::Connect),
    (0x0009_00B0, SMARTCARD_DEVICE_ID, Expect::Connect),
    (0x0009_00A0, SMARTCARD_DEVICE_ID, Expect::StatusChange),
    (0x0009_00A4, SMARTCARD_DEVICE_ID, Expect::StatusChange),
    (0x0009_00D0, SMARTCARD_DEVICE_ID, Expect::Unclaimed),
    (0x0009_00B0, 1, Expect::Unclaimed),
    (0x0009_00A4, 1, Expect::Unclaimed),
    (0x0009_00B0, SMARTCARD_DEVICE_ID, Expect::Connect),
];

/// Wraps an NDR `body` in an RDPDR device control IRP (the same framing xrdp 0.9.24 sends and
/// the unit tests in `decode.rs` use): shared header, device IO request, device control
/// request, then the RPCE stream and type headers.
pub fn wrap(ioctl: u32, device_id: u32, body: &[u8]) -> Vec<u8> {
    let mut irp = Vec::with_capacity(72 + body.len());
    for word in [0x4952_4472, device_id, 0, 7, 0x0E, 0, 2048] {
        irp.extend_from_slice(&word.to_le_bytes());
    }
    let input = u32::try_from(16 + body.len()).unwrap_or(u32::MAX);
    irp.extend_from_slice(&input.to_le_bytes());
    irp.extend_from_slice(&ioctl.to_le_bytes());
    irp.extend_from_slice(&[0; 20]);
    irp.extend_from_slice(&0x0008_1001u32.to_le_bytes());
    irp.extend_from_slice(&0xCCCC_CCCCu32.to_le_bytes());
    let object = u32::try_from(body.len()).unwrap_or(u32::MAX);
    irp.extend_from_slice(&object.to_le_bytes());
    irp.extend_from_slice(&0u32.to_le_bytes());
    irp.extend_from_slice(body);
    irp
}

/// Runs one fuzz input.
pub fn run(data: &[u8]) {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    if mode & 1 != 0 {
        check(rest, None);
        return;
    }
    let (ioctl, device_id, expect) = IOCTLS[usize::from((mode >> 1) & 7)];
    check(&wrap(ioctl, device_id, rest), Some(expect));
}

fn check(payload: &[u8], expect: Option<Expect>) {
    let result = lenient_call(payload);
    // Decoding is a pure function of the payload.
    assert_eq!(
        format!("{result:?}"),
        format!("{:?}", lenient_call(payload)),
        "decoding is not deterministic"
    );

    match (&result, expect) {
        (Some(_), Some(Expect::Unclaimed)) => panic!("a call for IronRDP was claimed"),
        (None, Some(Expect::Connect | Expect::StatusChange)) => {
            panic!("a smart card Connect / GetStatusChange was not claimed")
        }
        _ => {}
    }

    match result {
        None => {}
        Some(Err(err)) => {
            // Rendering an error must not panic either.
            let _ = err.to_string();
        }
        Some(Ok((request, call))) => {
            assert_eq!(request.header.device_id, SMARTCARD_DEVICE_ID);
            let max_text = payload.len().saturating_mul(3);
            match call {
                ScardCall::ConnectCall(call) => {
                    assert!(
                        matches!(
                            request.io_control_code,
                            ScardIoCtlCode::ConnectA | ScardIoCtlCode::ConnectW
                        ),
                        "a Connect call for {:?}",
                        request.io_control_code
                    );
                    assert!(
                        call.reader.len() <= max_text,
                        "a name longer than the payload"
                    );
                }
                ScardCall::GetStatusChangeCall(call) => {
                    assert!(
                        matches!(
                            request.io_control_code,
                            ScardIoCtlCode::GetStatusChangeA | ScardIoCtlCode::GetStatusChangeW
                        ),
                        "a GetStatusChange call for {:?}",
                        request.io_control_code
                    );
                    assert!(
                        call.states.len() <= MAX_READER_STATES + 1,
                        "{} reader states decoded",
                        call.states.len()
                    );
                    if call.states.len() > MAX_READER_STATES {
                        assert!(
                            usize::try_from(call.states_length).unwrap_or(usize::MAX)
                                > MAX_READER_STATES,
                            "refused a call within the limit"
                        );
                    }
                    for state in &call.states {
                        assert!(state.reader.len() <= max_text);
                    }
                }
                other => panic!("decoded a call this decoder does not claim: {other:?}"),
            }
        }
    }
}
