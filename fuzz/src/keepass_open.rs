//! `keepass_open` target: arbitrary bytes read as a KDBX database with the fixed password
//! `transitus_vault_keepass::fuzzing::PASSWORD`.
//!
//! Inputs whose header asks for more key derivation work than a fuzz run can afford are skipped
//! (the production bounds are tested in transitus-vault-keepass). The database is opened as the
//! source opens it, so a panic of the keepass crate stays contained on the parser thread; an
//! abort, stack overflow, hang or memory blow-up is a finding.
//!
//! Seeds in `fuzz/corpus/keepass_open/` are KDBX4 databases written with that password and a
//! cheap Argon2d configuration, so mutations reach past the key check, and a KDBX3 header with two
//! rounds fields.

/// Runs one fuzz input.
pub fn run(data: &[u8]) {
    transitus_vault_keepass::fuzzing::run(data);
}
