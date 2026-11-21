//! Shared connection transport abstraction: the [`transport::Transport`]
//! trait every protocol crate (SSH, Telnet, Serial, and RDP/VNC via
//! `transitus-display`) implements against, a
//! [`lifecycle::ConnectionLifecycle`] driving connect/reconnect
//! transitions, a [`keepalive::KeepaliveScheduler`], and a
//! [`mock::MockTransport`] for tests. See `transport`'s module doc for why
//! this crate uses native return-position `impl Future` instead of the
//! `async-trait` crate.

pub mod attempts;
pub mod keepalive;
pub mod knock;
pub mod lifecycle;
pub mod mock;
pub mod restriction;
pub mod timeout;
pub mod transport;

pub use transitus_core::sync::MutexExt;
