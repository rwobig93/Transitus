//! Which errors of a session that was up are worth a reconnect.

use crate::error::RfbError;

/// When to reconnect after the link is lost. Only transport failures of a session that was up
/// are retried; see [`is_transient`].
pub use transitus_proto::lifecycle::ReconnectPolicy;

/// Transport failures (reset, EOF, refused, timeout) are worth a reconnect; authentication,
/// identity, negotiation and protocol errors are not - retrying cannot fix them and could hide
/// an attack.
pub fn is_transient(error: &RfbError) -> bool {
    matches!(error, RfbError::Io(_) | RfbError::TimedOut(_))
}
