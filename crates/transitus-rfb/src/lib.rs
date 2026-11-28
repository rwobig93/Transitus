//! `transitus-rfb`: an async, MIT-licensed RFB/VNC client protocol engine.
//!
//! Implements RFC 6143's core: the version handshake (3.3/3.7/3.8), the
//! security-type negotiation framework (with `None` and VNC Authentication
//! implemented directly - see [`security`]), `ClientInit`/`ServerInit`,
//! pixel formats, `SetEncodings`, `FramebufferUpdateRequest` and the
//! inbound `FramebufferUpdate` parser (with a [`decoder::RfbDecoder`]
//! plug-in point implementing Raw and CopyRect), key/pointer events, cut
//! text, and a pseudo-encoding registration framework
//! ([`encodings::PseudoEncoding`]).
//!
//! This crate is protocol-only: no GUI/display dependency, and no
//! dependency on `transitus-proto`'s `Transport` trait (still an empty
//! skeleton as of this crate landing - see [`client::RfbClient`]'s docs).
//! [`client::RfbClient`] is generic over any
//! `AsyncRead + AsyncWrite + Unpin + Send` transport so callers can adapt
//! whatever concrete socket type they have.
//!
//! ## Scope
//!
//! RFC 6143 core plus the rfbproto security types VeNCrypt (rustls),
//! Tight, RealVNC RA2/RA2ne, Apple ARD and UltraVNC MS-Logon II, driven by
//! [`security::SecurityNegotiator`], and the decoders in
//! [`decoders`], and multi-head screen layouts (ExtendedDesktopSize,
//! SetDesktopSize) in [`multimonitor`]. App/UI wiring is out of scope
//! here - see [`security::SecurityType`] and [`decoder::RfbDecoder`] for the
//! extension points.
//!
//! ## Third-party attribution
//!
//! No source code from other RFB/VNC client implementations (vnc-rs or
//! otherwise) is reused in this crate; the protocol logic is implemented
//! directly from RFC 6143, and DES encryption uses the RustCrypto `des`
//! crate rather than a hand-rolled or borrowed implementation. There is
//! therefore no `NOTICE` file in this crate - see the crate root's third-
//! party notices tooling (`xtask third-party-notices`) for dependency
//! license attribution instead.
#![warn(clippy::unwrap_used, clippy::expect_used)]

pub mod client;
pub mod decoder;
pub mod encodings;
pub mod error;
pub mod handshake;
pub mod init;
pub mod messages;
pub mod multimonitor;
pub mod pixel_format;
pub mod security;
pub mod session;
pub mod version;

pub use client::{RfbClient, ServerMessage};
pub use error::{FailureKind, RfbError, RfbFailure};
pub mod decoders;
pub mod pseudo;
