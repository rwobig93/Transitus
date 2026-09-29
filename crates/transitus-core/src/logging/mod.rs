//! Structured application diagnostic logging and secret redaction.
//!
//! This module is internal diagnostic logging only (startup, config, vault, SSH connection
//! events, and similar) - it is distinct from *session logging* (recording terminal session
//! transcripts to disk), which is a separate feature built on top of `tracing` later if needed.
//!
//! # `Secret<T>` vs the `secrecy` crate
//!
//! [`secret::Secret`] is hand-rolled rather than built on the `secrecy` crate. `secrecy`'s
//! `SecretBox<T>` was evaluated and rejected for this use case for three reasons:
//!
//! - Its `Debug` impl, while redacted, still prints the wrapped type's name (for example
//!   `SecretBox<alloc::string::String>([REDACTED])`), a minor information leak this crate's
//!   `Debug` avoids entirely by using a fixed placeholder with no type information.
//! - It has no `Display` impl at all, and this crate's `Secret<T>` needs one (see
//!   [`secret::Secret`]).
//! - Its `serde::Serialize` support is opt-in per wrapped type via a `SerializableSecret`
//!   marker trait, and when opted in it serializes the *real* value, not a redacted
//!   placeholder - the opposite of the "redaction by construction" guarantee required here
//!   (a struct containing a `Secret<T>` field must never leak the secret through
//!   `serde_json::to_string`, unconditionally, with no per-`T` opt-in required).
//!
//! [`secret::Secret`] mirrors `secrecy`'s core design (an explicit, grep-able
//! [`secret::Secret::expose_secret`] as the only way back to the inner value) but implements
//! `Debug`, `Display`, and `Serialize` itself so all three are unconditionally redacted, and
//! zeroizes on drop for every `T: Zeroize` rather than requiring an opt-in.
//!
//! # Log rotation
//!
//! [`init::init`] rotates the log file **daily** via `tracing-appender`'s
//! `rolling::daily`. `tracing-appender` has no built-in size-based rotation (only
//! minutely/hourly/daily/never), so "daily vs size-based" reduces to picking a time
//! granularity; daily keeps the file count bounded to roughly one file per day of use, which
//! is coarse enough to avoid excessive file counts for a desktop diagnostic log while still
//! bounding the growth of any single file to one day of activity. Retention/cleanup of old
//! rotated files is left to a future store-maintenance pass (out of scope here).
//!
//! # Log directory and file permissions
//!
//! Per the security research notes, log files may contain hostnames/usernames worth
//! protecting from other local users even though secrets themselves are redacted by
//! construction. [`init::init`] takes an already-resolved log directory (see below) and:
//!
//! - creates it with mode `0700` on unix if it does not already exist;
//! - forces the current day's log file to be created immediately (rather than lazily on
//!   first write) and sets its mode to `0600` on unix.
//!
//! This covers the file that is open for the lifetime of the process that calls
//! [`init::init`]. `tracing-appender` opens each new rotated file internally with the
//! platform default create mode (subject to umask) and does not expose a hook to set
//! permissions at rotation time, so a file created by a *midnight rotation* during a
//! long-running process only inherits the umask default, not an explicit `0600` - the
//! `0700` directory permission remains the primary access-control boundary in that case,
//! since other local users cannot traverse into the directory to open the file at all. On
//! Windows, permissions are left to the per-user profile ACL of the resolved directory; no
//! extra ACL is applied here.
//!
//! # Log directory resolution
//!
//! [`init::init`] accepts an already-resolved log directory path rather than deriving one
//! itself, to avoid duplicating path logic that belongs to the application's path
//! resolution (`AppPaths`, added later by a parallel item). Callers are expected to pass
//! the log directory defined by that convention once it exists.

pub mod init;
pub mod secret;

pub use init::{InitError, LogHandle, init};
pub use secret::Secret;
