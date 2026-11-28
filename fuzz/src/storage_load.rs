//! `storage_load` target: a stored settings or entity file through the parse and migration step
//! every store runs on load (`transitus_core::storage::fuzzing`).
//!
//! Input layout:
//!
//! | byte | meaning |
//! |------|---------|
//! | 0 | the stored type, modulo 5: session, folder, highlight profile, SSH protocol profile, settings and colour profile |
//! | 1.. | the file text (input that is not UTF-8 is skipped, as the stores read files as text) |
//!
//! Invariant: parsing returns a value or an error and never panics, and a value serializes
//! again without panicking. A failure is a defect in `transitus-core/src/storage/`.
//!
//! Seeds in `fuzz/corpus/storage_load/` are small valid and out-of-range files.

/// Runs one fuzz input.
pub fn run(data: &[u8]) {
    transitus_core::storage::fuzzing::run(data);
}
