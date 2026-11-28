//! Entry point of the `keepass_open` fuzz target: a KDBX buffer opened with a fixed password.
//!
//! The header's key derivation cost is held to [`KdfLimits::FUZZING`] first, as the production
//! bounds still allow minutes of work per input. The database is opened through
//! [`OpenDatabase::parse`], so a panic inside the keepass crate is contained on the parser
//! thread exactly as it is in the source. That containment is the behaviour under test: the
//! panic hook installed here is silent for the parser thread only, so a panic anywhere else,
//! or an abort, a stack overflow or a hang, still fails the run.

use std::panic;
use std::sync::Once;

use keepass::DatabaseKey;
use zeroize::Zeroizing;

use crate::database::OpenDatabase;
use crate::header::KdfLimits;

/// The password the seed databases of the target are written with.
pub const PASSWORD: &str = "fuzz";

/// Name of the thread [`OpenDatabase::parse`] runs the keepass parser on.
const PARSER_THREAD: &str = "keepass-parse";

static QUIET_PARSER_PANICS: Once = Once::new();

/// Runs one fuzz input.
pub fn run(data: &[u8]) {
    QUIET_PARSER_PANICS.call_once(|| {
        let previous = panic::take_hook();
        panic::set_hook(Box::new(move |info| {
            if std::thread::current().name() != Some(PARSER_THREAD) {
                previous(info);
            }
        }));
    });
    if !KdfLimits::FUZZING.permits(data) {
        return;
    }
    let key = DatabaseKey::new().with_password(PASSWORD);
    drop(OpenDatabase::parse(Zeroizing::new(data.to_vec()), key));
}
