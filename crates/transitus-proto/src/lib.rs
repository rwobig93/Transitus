//! Shared connection transport abstraction: the [`transport::Transport`]
//! trait every protocol crate (SSH, Telnet, Serial, and RDP/VNC via
//! `transitus-display`) implements against, a
//! [`lifecycle::ConnectionLifecycle`] driving connect/reconnect
//! transitions, the [`supervisor::supervise`] reconnect loop of the RDP
//! and VNC sessions, a [`keepalive::KeepaliveScheduler`], and a
//! [`mock::MockTransport`] for tests, and the [`certificate_trust`] of the
//! rustls-based TLS legs (FTPS, RDP). See `transport`'s module doc for why
//! this crate uses native return-position `impl Future` instead of the
//! `async-trait` crate.

#![warn(clippy::unwrap_used, clippy::expect_used)]

pub mod attempts;
pub mod certificate_trust;
pub mod keepalive;
pub mod knock;
pub mod lifecycle;
pub mod mock;
pub mod restriction;
pub mod supervisor;
pub mod timeout;
pub mod transport;

use std::future::Future;
use std::pin::Pin;

pub use transitus_core::sync::MutexExt;

// The server identity vocabulary, for the protocol crates that reach transitus-core only
// through this crate.
pub use transitus_core::storage::Fingerprint;
pub use transitus_core::trust::{PROMPT_TIMEOUT, TrustDecision};

/// A boxed, `Send` future: the object-safe return type of plug-in traits and hook closures
/// that must be usable as trait objects. The protocol crates re-export it.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
