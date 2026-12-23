//! Telnet client transport: a hand-written IAC parser and option
//! negotiation (`ECHO`, `SGA`, `BINARY`, `NAWS`, `TTYPE`) behind the shared
//! [`transitus_proto::transport::Transport`] trait. No maintained Telnet
//! crate exists (`libtelnet-rs` has been unmaintained for about five
//! years), and the parser handles untrusted server input, so it is bounded
//! and exposed to fuzzing through [`fuzz_session`].
//!
//! Telnet has no encryption; [`TelnetTransport::security_warning`] carries
//! the warning the session UI must show for the whole session.
//!
//! - [`iac`] - the byte-stream `IAC` parser and outbound escaping
//! - [`login`] - answering the server's login and password prompts with a chosen
//!   credential
//! - [`negotiate`] - per-option negotiation state (RFC 1143)
//! - [`session`] - parser plus negotiator as one I/O-free unit, and the
//!   fuzz entry point
//! - [`config`] - connection settings
//! - [`transport`] - the [`TelnetTransport`] implementation

#![warn(clippy::unwrap_used, clippy::expect_used)]

pub mod config;
pub mod iac;
pub mod login;
pub mod negotiate;
pub mod session;
pub mod transport;

pub use config::{DEFAULT_PORT, TelnetConfig, connect_target};
pub use login::{AutoLogin, LoginFuture, LoginSource, TelnetLogin};
pub use negotiate::NegotiatedOptions;
pub use session::{TelnetSession, fuzz_session};
pub use transport::{SecurityWarning, TelnetTransport, UNENCRYPTED_WARNING, parse_target};
