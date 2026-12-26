//! `script_manifest` target: the comment blocks a script file opens with (capabilities and
//! parameters), through `transitus_script::fuzzing::manifest`. They are read before the user is
//! asked anything, also for a script that is only listed.
//!
//! Input: 1 language byte (modulo 3: `--`, `//`, `#`) and the source. The harness adds nothing: a
//! panic here is a defect in `transitus-script`.
//!
//! Seeds in `fuzz/corpus/script_manifest/` come from `seeds_protocols.rs`.

/// Runs one fuzz input.
pub fn run(data: &[u8]) {
    transitus_script::fuzzing::manifest(data);
}
