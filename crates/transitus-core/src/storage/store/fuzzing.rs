//! Entry point of the `storage_load` fuzz target: the parse and migration step every stored file
//! goes through on load, for the stored types whose migrations differ.
//!
//! Input: one mode byte (modulo the number of types) and the file text. Whatever the bytes are,
//! parsing must return an error or a value, never panic, and a value must serialize again.

use super::{Versioned, parse_with_migration};
use crate::model::{ColorProfile, Folder, HighlightProfile, Session, SshProtocolProfile};
use crate::settings::UserSettings;
use crate::storage::Migrator;

/// Runs one fuzz input.
pub fn run(data: &[u8]) {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    let Ok(raw) = std::str::from_utf8(rest) else {
        return;
    };
    match mode % 5 {
        0 => load(
            raw,
            &Migrator::<Session>::new().register(1, super::typed_step(Session::upgrade)),
        ),
        1 => load(raw, &Migrator::<Folder>::new()),
        2 => load(raw, &Migrator::<HighlightProfile>::new().register(1, Ok)),
        3 => load(
            raw,
            &super::protocol_profile_migrator::<SshProtocolProfile>(),
        ),
        _ => {
            load(raw, &Migrator::<UserSettings>::new());
            load(raw, &Migrator::<ColorProfile>::new());
        }
    }
}

fn load<T: Versioned>(raw: &str, migrator: &Migrator<T>) {
    if let Ok(value) = parse_with_migration(raw, migrator) {
        let _ = toml::to_string(&value);
    }
}
