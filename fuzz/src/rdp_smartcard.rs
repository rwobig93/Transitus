//! The smart card IOCTL decoder of transitus-rdp (`channels/smartcard/decode.rs`, 5-8), compiled
//! in by path with the two constants it takes from its parent module. The IronRDP wire crates
//! (core, pdu, rdpdr) are the only dependencies it needs; the test
//! `constants_match_transitus_rdp` keeps the copies below in step with transitus-rdp.

/// `transitus_rdp::channels::smartcard::SMARTCARD_DEVICE_ID`.
pub const SMARTCARD_DEVICE_ID: u32 = 2;
/// `transitus_rdp::channels::smartcard::MAX_READER_STATES`.
pub const MAX_READER_STATES: usize = 16;

#[path = "../../crates/transitus-rdp/src/channels/smartcard/decode.rs"]
#[allow(dead_code)]
pub mod decode;
