#![no_main]

use libfuzzer_sys::fuzz_target;

// Input: 3 header bytes (scrollback limits, rows, columns) + byte-coded grid operations.
// Opcodes and invariants: fuzz/src/grid_ops.rs.
fuzz_target!(|data: &[u8]| {
    transitus_fuzz::grid_ops::run(data);
});
