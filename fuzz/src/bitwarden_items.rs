//! `bitwarden_items` target: what the Bitwarden CLI prints, and the search text a user types,
//! through the readers of transitus-vault-bitwarden.
//!
//! Input layout:
//!
//! | byte | meaning |
//! |------|---------|
//! | 0 | the reader, modulo 5: `bw get item`, `bw list items`, `bw status`, the session key, the search text |
//! | 1.. | the bytes that reader gets |
//!
//! Invariants: nothing panics, and an accepted search text is non-empty, does not start with `-`,
//! holds no control character and stays within `MAX_SEARCH_CHARS`.
//!
//! Seeds in `fuzz/corpus/bitwarden_items/` are item JSON of the shapes the CLI prints.

/// Runs one fuzz input.
pub fn run(data: &[u8]) {
    transitus_vault_bitwarden::fuzzing::run(data);
}
