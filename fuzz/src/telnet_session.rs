//! `telnet_session` target: the byte stream of a hostile Telnet server through
//! `transitus_telnet::fuzz_session` (5-3), the I/O-free session that wires the bounded IAC
//! parser and the RFC 1143 negotiator together.
//!
//! Input: the server's bytes. The entry point feeds them once whole and once in chunks sized
//! from the first `FUZZ_CHUNK_SELECTORS` bytes (which are also part of the stream), and panics
//! when terminal data or replies depend on the chunking, data grows beyond the input, the parser
//! buffers past its bound or replies amplify the input. The harness adds nothing: a panic here
//! is a defect in `transitus-telnet`.
//!
//! Seeds in `fuzz/corpus/telnet_session/` come from `seeds_protocols.rs`.

/// Runs one fuzz input.
pub fn run(data: &[u8]) {
    transitus_telnet::fuzz_session(data);
}
