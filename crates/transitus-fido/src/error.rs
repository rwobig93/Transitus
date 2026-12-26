//! Transport-level FIDO errors: what the HID device, the CTAPHID framing or a CTAP status says.

/// Why a security key operation failed below the application protocol.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FidoError {
    #[error("no FIDO security key is connected")]
    NoDevice,
    #[error("the security key does not hold this credential")]
    NoCredential,
    #[error("the security key requires a PIN")]
    PinRequired,
    #[error("wrong security key PIN")]
    PinInvalid,
    #[error(
        "the security key PIN is blocked; the key must be reset before it can be used, which deletes its credentials"
    )]
    PinBlocked,
    /// Too many wrong PINs in a row; a power cycle of the key ends it, unlike [`Self::PinBlocked`].
    #[error("too many wrong PINs in a row; unplug the security key and plug it in again")]
    PinAuthBlocked,
    #[error("the security key requires user verification but has no PIN set")]
    PinNotSet,
    #[error("the security key operation was cancelled")]
    Cancelled,
    #[error("timed out waiting for the security key")]
    Timeout,
    /// A CTAP status the other variants do not name.
    #[error("the security key answered with CTAP status 0x{0:02x}")]
    Ctap(u8),
    /// The device broke the CTAPHID framing rules.
    #[error("security key protocol error: {0}")]
    Protocol(String),
    #[error("security key backend: {0}")]
    Backend(String),
}

impl FidoError {
    /// The error a non-zero CTAP status byte stands for.
    pub fn from_status(status: u8) -> Self {
        match status {
            0x2D => Self::Cancelled,
            0x2E => Self::NoCredential,
            0x2F | 0x3A => Self::Timeout,
            0x31 | 0x33 => Self::PinInvalid,
            0x32 => Self::PinBlocked,
            0x34 => Self::PinAuthBlocked,
            0x35 => Self::PinNotSet,
            0x36 => Self::PinRequired,
            other => Self::Ctap(other),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ctap_statuses_map_to_their_errors() {
        for (status, expected) in [
            (0x2D, FidoError::Cancelled),
            (0x2E, FidoError::NoCredential),
            (0x2F, FidoError::Timeout),
            (0x31, FidoError::PinInvalid),
            (0x32, FidoError::PinBlocked),
            (0x34, FidoError::PinAuthBlocked),
            (0x35, FidoError::PinNotSet),
            (0x36, FidoError::PinRequired),
            (0x01, FidoError::Ctap(0x01)),
        ] {
            assert_eq!(FidoError::from_status(status), expected, "{status:#x}");
        }
    }
}
