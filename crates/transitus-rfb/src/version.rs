//! RFC 6143 section 7.1.1 protocol version handshake.

use crate::error::RfbError;

/// The RFB protocol versions this crate negotiates. RFC 6143 defines
/// exactly these three; any other minor version is treated as unsupported
/// rather than guessed at (see [`ProtocolVersion::negotiate`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProtocolVersion {
    /// RFB 3.3 - server unilaterally dictates the security type; no
    /// `SecurityResult` message for `None` security (RFC 6143 Appendix A.1).
    Rfb33,
    /// RFB 3.7 - client chooses from a server-offered list of security
    /// types; still no `SecurityResult` for `None` security.
    Rfb37,
    /// RFB 3.8 - like 3.7, plus a `SecurityResult` (with failure reason
    /// string) for every security type, including `None`.
    Rfb38,
}

impl ProtocolVersion {
    /// The 12-byte `RFB xxx.yyy\n` line this client sends back to the
    /// server once it has parsed the server's greeting.
    pub const fn client_bytes(self) -> &'static [u8; 12] {
        match self {
            ProtocolVersion::Rfb33 => b"RFB 003.003\n",
            ProtocolVersion::Rfb37 => b"RFB 003.007\n",
            ProtocolVersion::Rfb38 => b"RFB 003.008\n",
        }
    }

    /// Parses the server's 12-byte greeting and negotiates a supported
    /// version. Minor versions 0-3 negotiate as 3.3, 4-7 as 3.7, and 8 or
    /// above as 3.8 (matching how widely-deployed clients treat "3.8 or
    /// newer" as the terminal, best-available RFC 6143 behaviour - the
    /// occasional non-standard higher minor version some servers report,
    /// e.g. TightVNC's `003.889`, is handled the same way). Major versions
    /// other than 3, or a malformed greeting, are rejected.
    pub fn negotiate(server_greeting: &[u8; 12]) -> Result<Self, RfbError> {
        let malformed = || RfbError::MalformedVersion(*server_greeting);

        if &server_greeting[0..4] != b"RFB "
            || server_greeting[7] != b'.'
            || server_greeting[11] != b'\n'
        {
            return Err(malformed());
        }

        let major = parse_u16_field(&server_greeting[4..7]).ok_or_else(malformed)?;
        let minor = parse_u16_field(&server_greeting[8..11]).ok_or_else(malformed)?;

        if major != 3 {
            return Err(RfbError::UnsupportedVersion { major, minor });
        }

        match minor {
            0..=3 => Ok(ProtocolVersion::Rfb33),
            4..=7 => Ok(ProtocolVersion::Rfb37),
            _ => Ok(ProtocolVersion::Rfb38),
        }
    }

    /// Whether the security-type list is client-chosen (3.7+) rather than
    /// server-dictated as a single value (3.3).
    pub const fn client_chooses_security_type(self) -> bool {
        !matches!(self, ProtocolVersion::Rfb33)
    }

    /// Whether a `SecurityResult` failure on this version carries a UTF-8
    /// reason string (3.8 only; RFC 6143 section 7.1.3).
    pub const fn has_security_result_reason(self) -> bool {
        matches!(self, ProtocolVersion::Rfb38)
    }
}

fn parse_u16_field(field: &[u8]) -> Option<u16> {
    if !field.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(field).ok()?.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn negotiates_3_3_3_7_and_3_8_exactly() {
        assert_eq!(
            ProtocolVersion::negotiate(b"RFB 003.003\n").unwrap(),
            ProtocolVersion::Rfb33
        );
        assert_eq!(
            ProtocolVersion::negotiate(b"RFB 003.007\n").unwrap(),
            ProtocolVersion::Rfb37
        );
        assert_eq!(
            ProtocolVersion::negotiate(b"RFB 003.008\n").unwrap(),
            ProtocolVersion::Rfb38
        );
    }

    #[test]
    fn treats_newer_minor_versions_as_3_8() {
        assert_eq!(
            ProtocolVersion::negotiate(b"RFB 003.889\n").unwrap(),
            ProtocolVersion::Rfb38
        );
    }

    #[test]
    fn rejects_an_unsupported_major_version_without_panicking() {
        let err = ProtocolVersion::negotiate(b"RFB 004.000\n").unwrap_err();
        assert!(matches!(
            err,
            RfbError::UnsupportedVersion { major: 4, minor: 0 }
        ));
    }

    #[test]
    fn rejects_a_malformed_greeting_without_panicking() {
        for greeting in [
            *b"NOT A GREET\n",
            *b"RFB 003x008\n",
            *b"RFB 003.008X",
            *b"RFB 0AA.008\n",
        ] {
            assert!(matches!(
                ProtocolVersion::negotiate(&greeting),
                Err(RfbError::MalformedVersion(_))
            ));
        }
    }

    #[test]
    fn client_bytes_round_trip_through_negotiate() {
        for version in [
            ProtocolVersion::Rfb33,
            ProtocolVersion::Rfb37,
            ProtocolVersion::Rfb38,
        ] {
            assert_eq!(
                ProtocolVersion::negotiate(version.client_bytes()).unwrap(),
                version
            );
        }
    }
}
