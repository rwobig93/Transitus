//! [`X11Error`], in its own file so `fuzz/` can compile `x11/proto.rs` and `x11/display.rs` by
//! path without the russh-based forwarder in `x11.rs` (this file needs only `thiserror`).

/// Why X11 forwarding cannot work, or why a forwarded connection was refused. Never carries
/// cookie bytes.
#[derive(Clone, Debug, thiserror::Error)]
pub enum X11Error {
    #[error("trusted X11 forwarding needs an explicit confirmation")]
    TrustedNotConfirmed,
    #[error("no local X server: {0}")]
    NoLocalServer(String),
    #[error("invalid X display `{0}`")]
    InvalidDisplay(String),
    #[error("the local X server at {endpoint} is unreachable: {reason}")]
    LocalServerUnreachable { endpoint: String, reason: String },
    #[error("the local X server refused the connection: {0}")]
    LocalServerRefused(String),
    #[error(
        "the local X server does not support the SECURITY extension, so untrusted X11 forwarding is unavailable"
    )]
    UntrustedUnsupported,
    #[error("local X server protocol error: {0}")]
    LocalProtocol(String),
    #[error("could not generate a cookie: no secure random source")]
    Random,
    #[error("malformed X11 connection setup: {0}")]
    MalformedSetup(&'static str),
    #[error("X11 connection rejected: wrong authorization")]
    BadCookie,
    #[error("X11 forwarding is closed")]
    Closed,
}
