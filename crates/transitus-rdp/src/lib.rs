//! RDP client core on IronRDP (7-2): [`RdpSession`] connects, authenticates and keeps a
//! session's desktop in a `transitus_display::SharedFramebuffer`, following the contract in
//! `transitus_display`'s crate docs.
//!
//! # Security (security.md section 4)
//!
//! - **Server certificate.** Validated against the OS trust store, then the user's pins
//!   ([`FilePinStore`]); an unknown or changed certificate fails the handshake and goes to the
//!   [`TrustPrompter`]. Nothing is accepted silently ([`tls`]).
//! - **NLA.** [`RdpSecurity::Nla`] (the default) offers only CredSSP, so a server without NLA
//!   fails instead of downgrading; [`RdpSecurity::TlsOnly`] is the per-session opt-out, which
//!   the UI must flag for the whole session. CredSSP uses NTLM, or Kerberos when sspi finds a
//!   KDC for the user's realm ([`kdc`]). Smart card NLA is not supported (7-12 no-go); a session
//!   whose redirected reader has [`SmartCardShare::sign_in_without_nla`] connects TLS only,
//!   without auto-logon or password, for that session alone ([`RdpConfig::security_in_use`]).
//! - **Credentials** arrive per connection in [`Credentials`] (the password is a
//!   `transitus_core::logging::Secret`) and are never logged by this crate. IronRDP's own
//!   `Debug` of its connector config would show the password, so that config is built only
//!   inside the connect call and never formatted.
//!
//! # IronRDP findings (versions pinned 2026-09, see Cargo.toml)
//!
//! - `ironrdp-tls` accepts any certificate and enables `SSLKEYLOGFILE`; not used.
//! - RD Gateway: `ironrdp-mstsgu` 0.0.1 skips gateway certificate validation, sends the gateway
//!   password as HTTP Basic auth to that unverified endpoint, supports no NTLM/Kerberos gateway
//!   auth, panics (`assert!`) on a short packet and ignores the RDP port. Not used: gateway
//!   support is a follow-up (own MS-TSGU transport over [`Dialer`] with this crate's TLS
//!   validation). KDC proxy (MS-KKDCP) likewise.
//! - Codecs: RemoteFX, planar, interleaved RLE and uncompressed bitmaps through
//!   `ironrdp-session`. EGFX (`ironrdp-egfx` 0.3) only decodes AVC420 (needs an H.264 decoder)
//!   and uncompressed surfaces itself; not offered. Bulk compression is on (RDP 6.1, decoded by
//!   `ironrdp-session` on both update paths).
//! - Resize and desktop scale: `ironrdp-displaycontrol` monitor layouts ([`display`]);
//!   multi-monitor layouts and what IronRDP lacks for them in [`multimonitor`] (7-3).
//! - Virtual channels (7-4, [`channels`]): clipboard text (`ironrdp-cliprdr`) and one shared
//!   folder (`ironrdp-rdpdr`, our own confined backend), both off by default; no audio output.
//!   One local smart card reader over RDPDR (7-11), off by default, replayed on local PC/SC.
//!
//! # Tunnels
//!
//! A [`Dialer`] may open any byte stream, so an SSH jump chain (5-4 `TunnelStream`, wrapped
//! with [`sync_stream`]) carries RDP unchanged; TLS and CredSSP still target the RDP host. A
//! [`Dialer::routed`] route also carries a server redirection to another host (an RD Connection
//! Broker's session host): the target is checked like any server, see [`session`].

use std::future::Future;
use std::pin::Pin;

pub mod channels;
pub mod config;
mod credssp;
pub mod display;
pub mod error;
pub mod input;
mod kdc;
pub mod multimonitor;
mod negotiation;
pub mod pins;
pub mod reconnect;
mod redirect;
pub mod session;
pub mod stream;
pub mod tls;

pub use channels::{ChannelConfig, ClipboardFailure, DriveShare, DriveShareError, SmartCardShare};
pub use config::{Credentials, DEFAULT_KEYBOARD_LAYOUT, RdpConfig, RoutingCookie};
pub use display::{DesktopLayout, ResizeNegotiator};
pub use error::RdpError;
pub use multimonitor::MultiMonitor;
pub use pins::{FilePinStore, Fingerprint, MemoryPinStore, PinStore};
pub use reconnect::{Reconnector, Refreshed, RetryRefresh, RetryTarget};
pub use session::{ConnectionInfo, RDP_CONNECT_TIMEOUT, RdpEvent, RdpSession, SessionEnv};
pub use stream::{Connection, Dialer, RdpStream, sync_stream};
pub use tls::{
    CertificateInfo, CertificateTrust, RDP_PROMPT_TIMEOUT, RejectUntrusted, TrustDecision,
    TrustProblem, TrustPrompter, UntrustedCertificate,
};
pub use transitus_core::model::RdpSecurity;

/// A boxed, `Send` future (the prompt and dial seams).
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
