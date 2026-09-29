//! Replies from the terminal back to the host.
//!
//! The parser never writes to a transport. Status reports it answers on its
//! own (DA1/DA2, DSR, CPR, DECRQM) go straight to a [`ReplyChannel`];
//! replies that can carry terminal state or host-influenced text (title
//! report, DECRQSS, color queries, OSC 52 read) are composed only after the
//! [`crate::gate::SecurityGate`] allows them, then sent the same way.

/// Sink for reply bytes, implemented by the transport layer.
///
/// Called synchronously from inside [`crate::parser::TermParser::feed`], so
/// implementations must not block: queue the bytes (bounded, dropping or
/// disconnecting on overflow) and write them from the transport task.
pub trait ReplyChannel: Send {
    fn send(&mut self, bytes: &[u8]);
}

/// Discards every reply (headless parsing, fuzzing, replay).
#[derive(Clone, Copy, Debug, Default)]
pub struct NullReply;

impl ReplyChannel for NullReply {
    fn send(&mut self, _bytes: &[u8]) {}
}

/// Primary device attributes (DA1): VT220 with ANSI color.
pub const PRIMARY_DA: &[u8] = b"\x1b[?62;22c";

/// Secondary device attributes (DA2): VT220, firmware 10, no ROM cartridge.
pub const SECONDARY_DA: &[u8] = b"\x1b[>1;10;0c";
