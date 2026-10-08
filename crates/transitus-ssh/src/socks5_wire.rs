//! SOCKS5 wire constants (RFC 1928, RFC 1929) and the `ATYP ADDR PORT` address codec shared by
//! the proxy client (`proxy.rs`) and the dynamic-forward server parser (`forward/socks.rs`).
//!
//! Self-contained by rule (std only): both users are also compiled into `fuzz/` by `#[path]`
//! as `crate::socks5_wire`, so this file must not import anything else from the crate.

use std::net::{Ipv4Addr, Ipv6Addr};

pub const VERSION: u8 = 0x05;
/// Version byte of the RFC 1929 username/password sub-negotiation.
pub const AUTH_VERSION: u8 = 0x01;
pub const METHOD_NO_AUTH: u8 = 0x00;
pub const METHOD_USERNAME_PASSWORD: u8 = 0x02;
pub const METHOD_NONE_ACCEPTABLE: u8 = 0xFF;
pub const CMD_CONNECT: u8 = 0x01;
pub const ATYP_IPV4: u8 = 0x01;
pub const ATYP_DOMAIN: u8 = 0x03;
pub const ATYP_IPV6: u8 = 0x04;
/// The longest domain name a one-byte length can carry.
pub const MAX_DOMAIN_LEN: usize = 255;

/// SOCKS5 reply codes (RFC 1928 section 6).
pub mod reply {
    pub const SUCCEEDED: u8 = 0x00;
    pub const GENERAL_FAILURE: u8 = 0x01;
    pub const NOT_ALLOWED: u8 = 0x02;
    pub const NETWORK_UNREACHABLE: u8 = 0x03;
    pub const HOST_UNREACHABLE: u8 = 0x04;
    pub const CONNECTION_REFUSED: u8 = 0x05;
    pub const TTL_EXPIRED: u8 = 0x06;
    pub const COMMAND_NOT_SUPPORTED: u8 = 0x07;
    pub const ADDRESS_TYPE_NOT_SUPPORTED: u8 = 0x08;
}

/// Result of a parse attempt over the bytes received so far.
#[derive(Debug)]
pub enum Parsed<T> {
    /// More input needed: the message needs at least this many bytes in total (always greater
    /// than the input length).
    Need(usize),
    /// A complete message; `consumed` bytes of the input belong to it.
    Done { message: T, consumed: usize },
}

/// Why an address could not be encoded or decoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum AddressError {
    #[error("unsupported SOCKS address type {0:#04x}")]
    UnsupportedType(u8),
    #[error("empty SOCKS domain name")]
    EmptyDomain,
    #[error("SOCKS domain name longer than {MAX_DOMAIN_LEN} bytes")]
    DomainTooLong,
    #[error("invalid SOCKS domain name")]
    InvalidDomain,
}

/// A SOCKS5 address. A domain is kept as the raw wire bytes: each side applies its own policy
/// (the server rejects unprintable names, the client only displays a sanitized copy).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Address {
    V4(Ipv4Addr),
    V6(Ipv6Addr),
    Domain(Vec<u8>),
}

impl Address {
    /// Appends `ATYP ADDR PORT`.
    pub fn encode(&self, port: u16, out: &mut Vec<u8>) -> Result<(), AddressError> {
        match self {
            Address::V4(ip) => {
                out.push(ATYP_IPV4);
                out.extend_from_slice(&ip.octets());
            }
            Address::V6(ip) => {
                out.push(ATYP_IPV6);
                out.extend_from_slice(&ip.octets());
            }
            Address::Domain(name) => {
                if name.is_empty() {
                    return Err(AddressError::EmptyDomain);
                }
                let len = u8::try_from(name.len()).map_err(|_| AddressError::DomainTooLong)?;
                out.extend_from_slice(&[ATYP_DOMAIN, len]);
                out.extend_from_slice(name);
            }
        }
        out.extend_from_slice(&port.to_be_bytes());
        Ok(())
    }

    /// Decodes `ATYP ADDR PORT` from the start of `input`. A bad type or an empty domain is
    /// reported as soon as the byte that shows it is visible; `Need` is the total length of
    /// the `ATYP ADDR PORT` run, as far as it is known yet.
    pub fn decode(input: &[u8]) -> Result<Parsed<(Address, u16)>, AddressError> {
        let Some(&atyp) = input.first() else {
            return Ok(Parsed::Need(1));
        };
        let (addr_len, addr_at) = match atyp {
            ATYP_IPV4 => (4, 1),
            ATYP_IPV6 => (16, 1),
            ATYP_DOMAIN => {
                let Some(&len) = input.get(1) else {
                    return Ok(Parsed::Need(2));
                };
                if len == 0 {
                    return Err(AddressError::EmptyDomain);
                }
                (usize::from(len), 2)
            }
            other => return Err(AddressError::UnsupportedType(other)),
        };
        let total = addr_at + addr_len + 2;
        let Some(rest) = input.get(addr_at..total) else {
            return Ok(Parsed::Need(total));
        };
        let (bytes, port) = rest.split_at(addr_len);
        let port = u16::from_be_bytes([port[0], port[1]]);
        let address = match atyp {
            ATYP_IPV4 => Address::V4(Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3])),
            ATYP_IPV6 => {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(bytes);
                Address::V6(Ipv6Addr::from(octets))
            }
            _ => Address::Domain(bytes.to_vec()),
        };
        Ok(Parsed::Done {
            message: (address, port),
            consumed: total,
        })
    }

    /// A domain name safe to pass on: non-empty UTF-8 without control or whitespace characters.
    pub fn printable_name(bytes: &[u8]) -> Result<String, AddressError> {
        let name = std::str::from_utf8(bytes).map_err(|_| AddressError::InvalidDomain)?;
        if name.is_empty() || name.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(AddressError::InvalidDomain);
        }
        Ok(name.to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn domain(len: usize) -> Address {
        Address::Domain(vec![b'a'; len])
    }

    fn encoded(address: &Address, port: u16) -> Vec<u8> {
        let mut out = Vec::new();
        address.encode(port, &mut out).unwrap();
        out
    }

    fn decoded(input: &[u8]) -> (Address, u16, usize) {
        match Address::decode(input).unwrap() {
            Parsed::Done {
                message: (address, port),
                consumed,
            } => (address, port, consumed),
            Parsed::Need(total) => panic!("expected a complete address, need {total}"),
        }
    }

    #[test]
    fn every_address_type_round_trips() {
        for address in [
            Address::V4(Ipv4Addr::new(192, 0, 2, 7)),
            Address::V6(Ipv6Addr::LOCALHOST),
            domain(1),
            domain(MAX_DOMAIN_LEN),
        ] {
            let wire = encoded(&address, 8443);
            assert_eq!(decoded(&wire), (address, 8443, wire.len()));
        }
    }

    #[test]
    fn encoding_matches_rfc_1928_layout() {
        assert_eq!(
            encoded(&Address::V4(Ipv4Addr::new(10, 0, 0, 1)), 22),
            [1, 10, 0, 0, 1, 0, 22]
        );
        assert_eq!(
            encoded(&Address::Domain(b"db".to_vec()), 5432),
            [&[3, 2, b'd', b'b'][..], &5432u16.to_be_bytes()].concat()
        );
        assert_eq!(
            encoded(&Address::V6(Ipv6Addr::LOCALHOST), 1).len(),
            1 + 16 + 2
        );
    }

    #[test]
    fn domain_length_is_bounded_when_encoding() {
        assert_eq!(
            domain(MAX_DOMAIN_LEN + 1).encode(80, &mut Vec::new()),
            Err(AddressError::DomainTooLong)
        );
        let mut out = Vec::new();
        assert_eq!(
            Address::Domain(Vec::new()).encode(80, &mut out),
            Err(AddressError::EmptyDomain)
        );
        assert!(
            out.is_empty(),
            "a failed encode must not leave bytes behind"
        );
    }

    #[test]
    fn truncated_input_asks_for_the_exact_total() {
        let wire = encoded(&domain(10), 80);
        assert!(matches!(Address::decode(&[]), Ok(Parsed::Need(1))));
        assert!(matches!(Address::decode(&wire[..1]), Ok(Parsed::Need(2))));
        for cut in 2..wire.len() {
            assert!(
                matches!(Address::decode(&wire[..cut]), Ok(Parsed::Need(total)) if total == wire.len()),
                "cut at {cut}"
            );
        }
        let v4 = encoded(&Address::V4(Ipv4Addr::LOCALHOST), 80);
        for cut in 1..v4.len() {
            assert!(matches!(
                Address::decode(&v4[..cut]),
                Ok(Parsed::Need(total)) if total == v4.len()
            ));
        }
    }

    #[test]
    fn malformed_addresses_are_rejected() {
        assert_eq!(
            Address::decode(&[9]).unwrap_err(),
            AddressError::UnsupportedType(9)
        );
        assert_eq!(
            Address::decode(&[ATYP_DOMAIN, 0]).unwrap_err(),
            AddressError::EmptyDomain
        );
    }

    #[test]
    fn trailing_bytes_are_left_unconsumed() {
        let mut wire = encoded(&Address::V4(Ipv4Addr::LOCALHOST), 80);
        let len = wire.len();
        wire.extend_from_slice(b"payload");
        assert_eq!(decoded(&wire).2, len);
    }

    #[test]
    fn printable_names_reject_unsafe_text() {
        assert_eq!(
            Address::printable_name(b"example.com").unwrap(),
            "example.com"
        );
        for bad in [&b""[..], b"a b", b"a\0b", b"a\nb", &[0xff, 0xfe]] {
            assert_eq!(
                Address::printable_name(bad),
                Err(AddressError::InvalidDomain)
            );
        }
    }
}
