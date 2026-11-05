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
    #[error("the security key PIN is blocked")]
    PinBlocked,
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
            0x32 | 0x34 => Self::PinBlocked,
            0x35 => Self::PinNotSet,
            0x36 => Self::PinRequired,
            other => Self::Ctap(other),
        }
    }

    /// The error for a message of the form `0xNN ...` as ctap-hid-fido2 reports CTAP statuses;
    /// any other message becomes [`FidoError::Backend`].
    pub fn from_message(message: &str) -> Self {
        let status = message
            .split(char::is_whitespace)
            .find_map(|word| word.strip_prefix("0x").or_else(|| word.strip_prefix("0X")))
            .and_then(|hex| u8::from_str_radix(hex, 16).ok());
        match status {
            Some(status) => match Self::from_status(status) {
                Self::Ctap(_) => Self::Backend(message.to_owned()),
                known => known,
            },
            None => Self::Backend(message.to_owned()),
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
            (0x35, FidoError::PinNotSet),
            (0x36, FidoError::PinRequired),
            (0x01, FidoError::Ctap(0x01)),
        ] {
            assert_eq!(FidoError::from_status(status), expected, "{status:#x}");
        }
    }

    #[test]
    fn library_messages_carry_the_status_in_their_first_hex_word() {
        assert_eq!(
            FidoError::from_message("0x31 CTAP2_ERR_PIN_INVALID   PIN Invalid."),
            FidoError::PinInvalid
        );
        assert_eq!(
            FidoError::from_message("0x2F CTAP2_ERR_USER_ACTION_TIMEOUT"),
            FidoError::Timeout
        );
        assert!(matches!(
            FidoError::from_message("FIDO device not found."),
            FidoError::Backend(_)
        ));
        assert!(
            matches!(FidoError::from_message("0x7F unknown"), FidoError::Backend(m) if m == "0x7F unknown"),
            "an unnamed status keeps the whole message"
        );
    }
}
