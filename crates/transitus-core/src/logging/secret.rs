use std::fmt;

use serde::{Serialize, Serializer};
use zeroize::Zeroize;

/// Placeholder that `Secret<T>` prints or serializes in place of the wrapped value, for
/// `Debug`, `Display`, and `Serialize` alike.
const REDACTED: &str = "[REDACTED]";

/// A wrapper that never exposes `T` through `Debug`, `Display`, or `Serialize`.
///
/// `Secret<T>` guarantees redaction *by construction*: its `Debug`, `Display`, and
/// `Serialize` impls always print or serialize a fixed [`REDACTED`] placeholder, regardless
/// of `T`'s own `Debug`/`Display`/`Serialize` impls, and regardless of where `Secret<T>` is
/// nested (a struct that derives `Serialize` and contains a `Secret<T>` field redacts that
/// field automatically, with no per-call-site opt-in). See the [module docs][crate::logging]
/// for why this is hand-rolled rather than built on the `secrecy` crate.
///
/// The only way to get the wrapped value back is [`Secret::expose_secret`], a deliberately
/// named, grep-able method - every call site that needs the real value is therefore
/// auditable.
///
/// `T` must implement [`Zeroize`] so that `Secret<T>` can zero its backing memory on drop;
/// this matches `secrecy`'s own design (`SecretBox<S: Zeroize>`) and lets 2-4's vault types
/// reuse `Secret<T>` and its zeroize-on-drop guarantee without redefining the wrapper.
pub struct Secret<T: Zeroize> {
    value: T,
}

impl<T: Zeroize> Secret<T> {
    /// Wraps `value` in a `Secret`.
    pub fn new(value: T) -> Self {
        Self { value }
    }

    /// Returns the wrapped value.
    ///
    /// This is the only way to read the real value out of a `Secret<T>`; every call site
    /// using it is grep-able for `expose_secret`.
    pub fn expose_secret(&self) -> &T {
        &self.value
    }
}

impl<T: Zeroize> From<T> for Secret<T> {
    fn from(value: T) -> Self {
        Self::new(value)
    }
}

impl<T: Zeroize> fmt::Debug for Secret<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Secret").field(&REDACTED).finish()
    }
}

impl<T: Zeroize> fmt::Display for Secret<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED)
    }
}

impl<T: Zeroize> Serialize for Secret<T> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(REDACTED)
    }
}

impl<T: Zeroize> Drop for Secret<T> {
    fn drop(&mut self) {
        self.value.zeroize();
    }
}

#[cfg(test)]
#[path = "redaction_tests.rs"]
mod redaction_tests;
