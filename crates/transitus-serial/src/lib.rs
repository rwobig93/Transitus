//! Serial port transport: enumeration, line configuration, control-line
//! actions (break, DTR, RTS) and reconnect-on-unplug, as a
//! [`transitus_proto::transport::Transport`].
//!
//! Serial carries raw bytes with no framing, so the transport passes them
//! through unmodified; resize is a no-op and keepalive does not apply (see
//! [`transport`] for both limitations).
//!
//! All OS access sits behind [`port::PortBackend`], so everything here is
//! testable without hardware using [`fake::FakeBackend`]; [`port::SystemBackend`]
//! is the real implementation over `tokio-serial`.
//!
//! ## Licensing
//! `tokio-serial` is MIT, but the `serialport` crate it builds on is MPL-2.0
//! (file-scoped weak copyleft; permitted by an exception in `deny.toml`). Its
//! notice is emitted into `THIRD-PARTY-NOTICES` automatically by
//! `cargo xtask third-party-notices` (cargo-about), which needs no per-crate
//! entry.
//!
//! ## System dependencies
//! `tokio-serial`'s `libudev` feature is deliberately not enabled: on Linux
//! `serialport` then enumerates ports (including USB vendor/product info)
//! from `/sys/class/tty` instead, so neither `libudev-dev` at build time nor
//! `libudev1` at run time is needed.

#![warn(clippy::unwrap_used, clippy::expect_used)]

pub mod fake;
pub mod port;
pub mod transport;

pub use port::{
    PortBackend, PortKind, SerialConfig, SerialError, SerialLink, SerialPortInfo, SystemBackend,
    UsbInfo, is_unplug_error, permission_denied_guidance,
};
pub use transport::{
    DEFAULT_BREAK_DURATION, DEFAULT_RECONNECT_INTERVAL, SerialControl, SerialTransport,
    reconnect_policy,
};
