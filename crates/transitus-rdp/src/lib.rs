//! RDP client core on IronRDP: [`RdpSession`] connects, authenticates and keeps a
//! session's desktop in a `transitus_display::SharedFramebuffer`, following the contract in
//! `transitus_display`'s crate docs.
//!
//! # Security (security.md section 4)
//!
//! - **Server certificate.** Validated against the user's pins ([`FilePinStore`]), then the OS
//!   trust store for a server without a pin; an unknown or changed certificate (one that differs
//!   from the pin, even when the OS store vouches for it) fails the handshake and goes to the
//!   [`TrustPrompter`]. Nothing is accepted silently ([`tls`]).
//! - **RD Gateway certificate.** The OS's native roots, then the gateway's own pins; anything
//!   else goes to the [`TrustPrompter`] as a gateway certificate ([`gateway`]).
//! - **NLA.** [`RdpSecurity::Nla`] (the default) offers only CredSSP, so a server without NLA
//!   fails instead of downgrading; [`RdpSecurity::TlsOnly`] is the per-session opt-out, which
//!   the UI must flag for the whole session. CredSSP uses NTLM, or Kerberos when sspi finds a
//!   KDC for the user's realm ([`kdc`]). Smart card NLA is not supported (smart card sign-in without NLA no-go); a session
//!   whose redirected reader has [`SmartCardShare::sign_in_without_nla`] connects TLS only,
//!   without auto-logon or password, for that session alone ([`RdpConfig::security_in_use`]).
//! - **Credentials** arrive per connection in [`Credentials`] (the password is a
//!   `transitus_core::logging::Secret`) and are never logged by this crate. IronRDP's own
//!   `Debug` of its connector config would show the password, so that config is built only
//!   inside the connect call and never formatted; the same holds for the gateway's connect
//!   target, whose `Debug` shows the gateway password.
//!
//! # IronRDP findings (versions pinned 2026-09, see Cargo.toml)
//!
//! - `ironrdp-tls` validates only against native roots and always enables `SSLKEYLOGFILE`; the
//!   RDP leg uses our own TLS ([`tls`]).
//! - RD Gateway: `ironrdp-mstsgu` 0.1 ([`gateway`]) with gateway certificate validation (native
//!   roots, then our pins through its callback), Negotiate/NTLM/Basic sign-in and the RDP port;
//!   it opens its own connections, so no jump host or proxy in front of a gateway, and some
//!   `assert!`s remain on gateway packets. KDC proxy (MS-KKDCP) is not used.
//! - Codecs: RemoteFX, planar, interleaved RLE and uncompressed bitmaps through
//!   `ironrdp-session`. The graphics pipeline (`ironrdp-egfx` 0.5, [`graphics`]) is offered
//!   when a session turns H.264 on and Cisco's OpenH264 library passes its pinned hash (it then
//!   advertises AVC444, capability sets 10.7 to 10, and AVC420, 8.1 and 8), or when it turns
//!   the pipeline on without H.264 ([`RdpConfig::graphics_pipeline`]: version 10 sets with AVC
//!   off, then 8), and `ironrdp-session` composites its surfaces into the session image.
//!   The classic codecs stay advertised in every case. Bulk compression is off:
//!   the connector cannot decompress the Share Data PDUs of a Deactivate-Reactivate sequence.
//! - Resize and desktop scale: `ironrdp-displaycontrol` monitor layouts ([`display`]);
//!   multi-monitor layouts and what IronRDP lacks for them in [`multimonitor`].
//! - Virtual channels ([`channels`]): clipboard text (`ironrdp-cliprdr`) and one shared
//!   folder (`ironrdp-rdpdr`, our own confined backend), both off by default; audio output
//!   (`ironrdp-rdpsnd`), off by default.
//!   One local smart card reader over RDPDR, off by default, replayed on local PC/SC.
//!   WebAuthn requests (MS-RDPEWA) behind a request guard, a site filter and an Allow prompt.
//!
//! # Tunnels
//!
//! A [`Dialer`] may open any byte stream, so an SSH jump chain (proxy chaining `TunnelStream`, wrapped
//! with [`sync_stream`]) carries RDP unchanged; TLS and CredSSP still target the RDP host. A
//! [`Dialer::routed`] route also carries a server redirection to another host (an RD Connection
//! Broker's session host): the target is checked like any server, see [`session`]. An RD Gateway
//! ([`GatewayDialer`]) is such a route too: a redirect keeps the gateway and tunnels to the new
//! server.

pub mod channels;
pub mod config;
mod credssp;
pub mod display;
pub mod error;
pub mod gateway;
pub mod graphics;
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

pub use channels::{
    ChannelConfig, ClipboardFailure, DriveShare, DriveShareError, SmartCardShare, WebAuthnRedirect,
};
pub use config::{Credentials, DEFAULT_KEYBOARD_LAYOUT, RdpConfig, RoutingCookie};
pub use display::{DesktopLayout, ResizeNegotiator};
pub use error::{RdpError, RdpFailure};
pub use gateway::{
    GatewayCredentials, GatewayDialer, GatewayEndpoint, GatewayEndpointError, GatewayLimits,
    ensure_process_provider,
};
pub use graphics::{H264Library, H264Unavailable};
pub use multimonitor::MultiMonitor;
pub use pins::{FilePinStore, Fingerprint, MemoryPinStore, PinStore};
pub use reconnect::{Reconnector, Refreshed, RetryRefresh, RetryTarget};
pub use session::{
    ConnectionInfo, InputProbe, RDP_CONNECT_TIMEOUT, RdpEvent, RdpInput, RdpSession, SessionEnv,
};
pub use stream::{Connection, Dialer, RdpStream, sync_stream};
pub use tls::{
    CertificateInfo, CertificateRole, CertificateTrust, RDP_PROMPT_TIMEOUT, RejectUntrusted,
    TrustDecision, TrustProblem, TrustPrompter, UntrustedCertificate,
};
pub use transitus_core::model::RdpSecurity;
pub use transitus_proto::BoxFuture;
pub use transitus_proto::attempts::ConnectAttempts;
