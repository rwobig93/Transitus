//! `script_rpc` target: what a client of the local API sends, through
//! `transitus_script::fuzzing::rpc_line` (the frame reader and the request parser, before any
//! authentication).
//!
//! Input: 1 byte for the frame limit (1 to 4096 bytes) and the bytes of the connection. The entry
//! point asserts that no line exceeds the limit and that every id to answer with is null, a string
//! or a number. The harness adds nothing: a panic here is a defect in `transitus-script`.
//!
//! Seeds in `fuzz/corpus/script_rpc/` come from `seeds_protocols.rs`.

/// Runs one fuzz input.
pub fn run(data: &[u8]) {
    transitus_script::fuzzing::rpc_line(data);
}
