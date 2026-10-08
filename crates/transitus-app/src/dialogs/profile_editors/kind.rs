//! What the shell needs to know about a profile type and how it reads and writes the stores:
//! the store, the delete guard and the kinds live in `transitus_core::profiles`, so the
//! automation API works on the same code.

pub use transitus_core::profiles::{
    DeleteError, ProfileEntry, ProfileKind, ProfileStore, Referrer,
};
