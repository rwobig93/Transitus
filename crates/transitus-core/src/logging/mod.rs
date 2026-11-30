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
//! [`init::init`] rotates the log file **daily** on the UTC date, naming files
//! `transitus.YYYY-MM-DD.log`. `tracing-appender` has no built-in size-based rotation (only
//! minutely/hourly/daily/never), so "daily vs size-based" reduces to picking a time
//! granularity; daily keeps the file count bounded to roughly one file per day of use, which
//! is coarse enough to avoid excessive file counts for a desktop diagnostic log while still
//! bounding the growth of any single file to one day of activity. On unix a small writer in
//! `init` does the rotation so it can set the file mode; on Windows `rolling::daily` is used.
//! Start-up deletes rotated files older than the app log retention setting
//! ([`AppLogRetention`]).
//!
//! # Log directory and file permissions
//!
//! Per the security research notes, log files may contain hostnames/usernames worth
//! protecting from other local users even though secrets themselves are redacted by
//! construction. [`init::init`] takes an already-resolved log directory (see below) and:
//!
//! - creates it with mode `0700` on unix if it does not already exist;
//! - forces the current day's log file to be created immediately (rather than lazily on
//!   first write) and sets the mode of every existing log file to `0600` on unix;
//! - creates each file opened by a later *midnight rotation* with mode `0600` too, so a
//!   long-running process has no permission gap on unix.
//!
//! On Windows a missing log directory is created with a protected DACL that grants only the
//! current user and SYSTEM (`storage::ensure_private_dir`), and every existing log file gets
//! that DACL too. An existing directory keeps its ACL; files a midnight rotation creates
//! inherit the directory's.
//!
//! # Noisy targets
//!
//! The graphics crates (`wgpu_hal`, `naga`, `wgpu_core`) are capped at WARN so their shader
//! dumps do not flood the default INFO log; the measurements are documented on the cap list
//! in `init`.
//!
//! Repeated WARN and ERROR lines of the graphics crates are rate limited too, and a failing
//! renderer is summarised in one line and exposed to the app (`graphics`).
//!
//! # Log directory resolution
//!
//! [`init::init`] accepts an already-resolved log directory path rather than deriving one
//! itself, to avoid duplicating path logic that belongs to the application's path
//! resolution (`AppPaths`, added later by a parallel item). Callers are expected to pass
//! the log directory defined by that convention once it exists.

pub mod graphics;
pub mod init;
pub mod retention;
pub mod secret;
pub mod single_line;

pub use graphics::{AdapterSummary, GraphicsSignals, GraphicsSnapshot};
pub use init::{InitError, LogHandle, init};
pub use retention::AppLogRetention;
pub use secret::Secret;
