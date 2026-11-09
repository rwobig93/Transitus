//! The RD Gateway an RDP session reaches its server through: a host and port to dial over HTTPS,
//! whose credential signs in to the gateway, when it is used and how it is spoken to. It is one inheritable unit
//! ([`RdpGatewayChoice`]), so a protocol profile can hand a gateway to every session that uses it.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::de::IntoDeserializer;
use serde::de::value::{Error as ValueError, StrDeserializer};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::model::credential_ref::CredentialRef;
use crate::model::inherit::{Wire, wire_json_schema};

/// The port a gateway is dialed on when the session names none.
pub const RDP_GATEWAY_PORT: u16 = 443;

/// Longest gateway host name, in bytes (the DNS limit).
pub const MAX_RDP_GATEWAY_HOST_LEN: usize = 253;

const SAME_AS_SESSION: &str = "same_as_session";
const ASK: &str = "ask";

/// Whose credential signs in to the gateway.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum GatewayCredential {
    /// The credential the session signs in to the server with. The default.
    #[default]
    SameAsSession,
    /// Ask for a user name and password each time the gateway needs them.
    Ask,
    /// This vault entry.
    Use(CredentialRef),
}

impl GatewayCredential {
    /// The vault entry chosen; `None` when the session's own credential is used or each time asked.
    pub fn id(self) -> Option<CredentialRef> {
        match self {
            Self::Use(credential) => Some(credential),
            Self::SameAsSession | Self::Ask => None,
        }
    }
}

// Wire: "same_as_session", "ask" or the vault id.
impl Serialize for GatewayCredential {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::SameAsSession => serializer.serialize_str(SAME_AS_SESSION),
            Self::Ask => serializer.serialize_str(ASK),
            Self::Use(credential) => credential.serialize(serializer),
        }
    }
}

impl<'de> Deserialize<'de> for GatewayCredential {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        match text.as_str() {
            SAME_AS_SESSION => Ok(Self::SameAsSession),
            ASK => Ok(Self::Ask),
            other => {
                let id: StrDeserializer<'_, ValueError> = other.into_deserializer();
                CredentialRef::deserialize(id).map(Self::Use).map_err(|_| {
                    serde::de::Error::custom(
                        "expected \"same_as_session\", \"ask\" or a credential id",
                    )
                })
            }
        }
    }
}

#[cfg(feature = "jsonschema")]
impl schemars::JsonSchema for GatewayCredential {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "GatewayCredential".into()
    }

    fn json_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "description": "Whose credential signs in to the RD Gateway: \"same_as_session\" \
                (the credential the session signs in with, the default), \"ask\" (asked for \
                each time) or the id of a vault entry.",
            "anyOf": [
                { "type": "string", "const": SAME_AS_SESSION },
                { "type": "string", "const": ASK },
                generator.subschema_for::<CredentialRef>(),
            ]
        })
    }
}

/// Why an [`RdpGateway`] cannot be used.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum RdpGatewayError {
    #[error("the gateway host must not be empty")]
    EmptyHost,
    #[error("the gateway host is longer than {MAX_RDP_GATEWAY_HOST_LEN} bytes")]
    HostTooLong,
    #[error(
        "the gateway host must be a bare host name or address, without a scheme, path, user \
         name, port, spaces or control characters"
    )]
    HostNotBare,
    #[error("the gateway port must not be 0")]
    ZeroPort,
}

/// When a session goes through its RD Gateway.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum RdpGatewayUsage {
    /// Every connection goes through the gateway. The default.
    #[default]
    Always,
    /// One direct attempt first; the gateway only when that attempt fails.
    WhenDirectFails,
    /// Servers at a local address ([`LocalAddress`]) are dialed directly, all others through
    /// the gateway.
    BypassLocal,
}

impl RdpGatewayUsage {
    pub const ALL: [Self; 3] = [Self::Always, Self::WhenDirectFails, Self::BypassLocal];

    /// Whether this is the default, which the stored table leaves out.
    pub fn is_default(&self) -> bool {
        *self == Self::Always
    }

    /// The route a connection attempt to `host` takes under this usage.
    pub fn route(self, host: &str) -> GatewayRoute {
        match self {
            Self::Always => GatewayRoute::Gateway,
            Self::WhenDirectFails => GatewayRoute::DirectThenGateway,
            Self::BypassLocal if LocalAddress::is_local(host) => GatewayRoute::Direct,
            Self::BypassLocal => GatewayRoute::Gateway,
        }
    }
}

/// How the client speaks to its RD Gateway. Chosen per gateway, never automatically: nothing
/// falls back from one to the other.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum RdpGatewayTransport {
    /// The HTTP transport: a WebSocket tunnel, else the two HTTP channels. The default.
    #[default]
    Http,
    /// RPC over HTTP (MS-RPCH), for gateways without the HTTP transport (Windows Server 2008 R2
    /// and older). Experimental. The gateway account signs in with a password only.
    RpcOverHttp,
}

impl RdpGatewayTransport {
    pub const ALL: [Self; 2] = [Self::Http, Self::RpcOverHttp];

    /// Whether this is the default, which the stored table leaves out.
    pub fn is_default(&self) -> bool {
        *self == Self::Http
    }
}

/// How one connection attempt reaches the server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GatewayRoute {
    /// Straight to the server.
    Direct,
    /// Through the gateway.
    Gateway,
    /// Straight to the server, then through the gateway when that fails.
    DirectThenGateway,
}

/// Whether a server host is on a local network, judged from the text alone: nothing is
/// resolved, because a lookup only to classify would leak the name and the dial resolves it
/// anyway.
///
/// Local are IPv4 literals in 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10 (shared
/// address space, used by overlay networks), 169.254.0.0/16 and 127.0.0.0/8; IPv6 literals in
/// fc00::/7, fe80::/10 and ::1 (an IPv4-mapped address by its IPv4 rules); and names without a
/// dot. A name with a dot, a trailing one included, is not local.
pub struct LocalAddress;

impl LocalAddress {
    pub fn is_local(host: &str) -> bool {
        let host = host.trim();
        let bare = host
            .strip_prefix('[')
            .and_then(|rest| rest.strip_suffix(']'))
            .unwrap_or(host);
        if bare.is_empty() {
            return false;
        }
        match bare.parse::<IpAddr>() {
            Ok(IpAddr::V4(address)) => Self::local_v4(address),
            Ok(IpAddr::V6(address)) => match address.to_ipv4_mapped() {
                Some(mapped) => Self::local_v4(mapped),
                None => Self::local_v6(address),
            },
            Err(_) => !bare.contains(['.', ':']),
        }
    }

    fn local_v4(address: Ipv4Addr) -> bool {
        let [a, b, ..] = address.octets();
        address.is_private()
            || address.is_loopback()
            || address.is_link_local()
            || (a == 100 && (64..=127).contains(&b))
    }

    fn local_v6(address: Ipv6Addr) -> bool {
        let first = address.segments()[0];
        address.is_loopback() || first & 0xfe00 == 0xfc00 || first & 0xffc0 == 0xfe80
    }
}

/// An RD Gateway: the host and port dialed over HTTPS, whose credential signs in to it, when
/// connections use it and the transport they speak to it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
pub struct RdpGateway {
    /// A host name, an IPv4 address or a bracketed IPv6 address, without scheme, path or port.
    pub host: String,
    /// The port dialed; absent means 443.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// Whose credential signs in to the gateway; absent means the session's own.
    #[serde(default)]
    pub credential: GatewayCredential,
    /// When connections use the gateway; absent means always.
    #[serde(default, skip_serializing_if = "RdpGatewayUsage::is_default")]
    pub usage: RdpGatewayUsage,
    /// How the gateway is spoken to; absent means HTTP.
    #[serde(default, skip_serializing_if = "RdpGatewayTransport::is_default")]
    pub transport: RdpGatewayTransport,
}

impl RdpGateway {
    /// The port a connection dials: the gateway's own, else 443.
    pub fn dial_port(&self) -> u16 {
        self.port.unwrap_or(RDP_GATEWAY_PORT)
    }

    /// Checks the host (not empty, at most 253 bytes, a bare name or address) and the port (not 0).
    pub fn validate(&self) -> Result<(), RdpGatewayError> {
        let host = self.host.as_str();
        if host.trim().is_empty() {
            return Err(RdpGatewayError::EmptyHost);
        }
        if host.len() > MAX_RDP_GATEWAY_HOST_LEN {
            return Err(RdpGatewayError::HostTooLong);
        }
        let bare = match host.strip_prefix('[') {
            Some(rest) => rest
                .strip_suffix(']')
                .is_some_and(|address| address.parse::<Ipv6Addr>().is_ok()),
            None => !host.contains([':', '/', '\\', '@', '?', '#']),
        };
        if !bare || host.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(RdpGatewayError::HostNotBare);
        }
        if self.port == Some(0) {
            return Err(RdpGatewayError::ZeroPort);
        }
        Ok(())
    }
}

/// The gateway unit: connect without a gateway ("none"), or through this one (a table).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RdpGatewayChoice {
    /// Connect to the server directly.
    None,
    /// Connect through this RD Gateway.
    Via(RdpGateway),
}

// Wire: "none" or the gateway table; v1 stores the table, or no key for "none".
impl Serialize for RdpGatewayChoice {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::None => serializer.serialize_str("none"),
            Self::Via(gateway) => gateway.serialize(serializer),
        }
    }
}

impl<'de> Deserialize<'de> for RdpGatewayChoice {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Ok(
            match Wire::<RdpGateway, RdpGateway>::read(
                deserializer,
                Some("none"),
                "\"none\" or a gateway table",
            )? {
                Wire::Keyword => Self::None,
                Wire::Scalar(gateway) | Wire::Table(gateway) => Self::Via(gateway),
            },
        )
    }
}

wire_json_schema!(RdpGatewayChoice, Some("none"), RdpGateway);

impl From<RdpGateway> for RdpGatewayChoice {
    fn from(gateway: RdpGateway) -> Self {
        Self::Via(gateway)
    }
}

impl RdpGatewayChoice {
    /// The gateway connected through; `None` connects without one.
    pub fn via(&self) -> Option<&RdpGateway> {
        match self {
            Self::None => None,
            Self::Via(gateway) => Some(gateway),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gateway(host: &str, port: Option<u16>) -> RdpGateway {
        RdpGateway {
            host: host.to_owned(),
            port,
            credential: GatewayCredential::SameAsSession,
            usage: RdpGatewayUsage::Always,
            transport: RdpGatewayTransport::Http,
        }
    }

    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    struct Holder {
        gateway: RdpGatewayChoice,
    }

    fn holder(choice: RdpGatewayChoice) -> Holder {
        Holder { gateway: choice }
    }

    #[test]
    fn every_credential_choice_round_trips_through_toml_and_json() {
        let id = CredentialRef::random();
        for credential in [
            GatewayCredential::SameAsSession,
            GatewayCredential::Ask,
            GatewayCredential::Use(id),
        ] {
            let original = RdpGateway {
                credential,
                ..gateway("gw.example.com", Some(8443))
            };
            let toml = toml::to_string(&original).expect("toml");
            assert_eq!(toml::from_str::<RdpGateway>(&toml).expect("read"), original);
            let json = serde_json::to_string(&original).expect("json");
            assert_eq!(
                serde_json::from_str::<RdpGateway>(&json).expect("read"),
                original
            );
        }
        assert_eq!(
            serde_json::to_string(&GatewayCredential::SameAsSession).unwrap(),
            "\"same_as_session\""
        );
        assert_eq!(
            serde_json::to_string(&GatewayCredential::Ask).unwrap(),
            "\"ask\""
        );
        assert_eq!(
            serde_json::to_string(&GatewayCredential::Use(id)).unwrap(),
            serde_json::to_string(&id).unwrap(),
            "a vault entry is a bare id"
        );
    }

    #[test]
    fn a_credential_that_is_neither_keyword_nor_id_is_refused() {
        for bad in ["\"sameassession\"", "\"\"", "\"Ask\"", "7", "{}"] {
            assert!(
                serde_json::from_str::<GatewayCredential>(bad).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn the_choice_is_none_or_a_gateway_table() {
        let via = RdpGatewayChoice::Via(RdpGateway {
            credential: GatewayCredential::Ask,
            ..gateway("gw.example.com", None)
        });
        for choice in [RdpGatewayChoice::None, via.clone()] {
            let text = toml::to_string(&holder(choice.clone())).expect("toml");
            assert_eq!(
                toml::from_str::<Holder>(&text).expect("read").gateway,
                choice
            );
            let json = serde_json::to_string(&holder(choice.clone())).expect("json");
            assert_eq!(
                serde_json::from_str::<Holder>(&json).expect("read").gateway,
                choice
            );
        }
        assert_eq!(
            toml::to_string(&holder(RdpGatewayChoice::None))
                .unwrap()
                .trim(),
            "gateway = \"none\""
        );
        assert!(serde_json::from_str::<RdpGatewayChoice>("\"direct\"").is_err());
        assert!(serde_json::from_str::<RdpGatewayChoice>("3").is_err());
        assert_eq!(via.via().map(RdpGateway::dial_port), Some(443));
        assert_eq!(RdpGatewayChoice::None.via(), None);
    }

    #[test]
    fn a_gateway_table_without_a_credential_uses_the_session_credential() {
        let read: RdpGateway = toml::from_str("host = \"gw\"").expect("read");
        assert_eq!(read.credential, GatewayCredential::SameAsSession);
        assert_eq!(read.port, None);
        let text = toml::to_string(&read).expect("toml");
        assert!(!text.contains("port"), "{text}");
    }

    #[test]
    fn validate_accepts_bare_hosts_and_refuses_the_rest() {
        assert_eq!(gateway("gw.example.com", None).validate(), Ok(()));
        assert_eq!(gateway("gw.example.com", Some(8443)).validate(), Ok(()));
        assert_eq!(gateway("10.0.0.7", None).validate(), Ok(()));
        assert_eq!(gateway("[2001:db8::1]", None).validate(), Ok(()));
        assert_eq!(gateway(&"a".repeat(253), None).validate(), Ok(()));

        for host in ["", "  "] {
            assert_eq!(
                gateway(host, None).validate(),
                Err(RdpGatewayError::EmptyHost)
            );
        }
        assert_eq!(
            gateway(&"a".repeat(254), None).validate(),
            Err(RdpGatewayError::HostTooLong)
        );
        for host in [
            "https://gw",
            "user@gw",
            "gw/path",
            "gw example.com",
            "gw.example.com ",
            "gw\n",
            "gw:443",
            "2001:db8::1",
            "[2001:db8::1",
            "[not-an-address]",
            "gw?x",
        ] {
            assert_eq!(
                gateway(host, None).validate(),
                Err(RdpGatewayError::HostNotBare),
                "{host:?}"
            );
        }
        assert_eq!(
            gateway("gw", Some(0)).validate(),
            Err(RdpGatewayError::ZeroPort)
        );
    }

    #[test]
    fn usage_is_left_out_of_the_table_while_it_is_the_default() {
        let read: RdpGateway = toml::from_str("host = \"gw\"").expect("read");
        assert_eq!(read.usage, RdpGatewayUsage::Always);
        assert!(!toml::to_string(&read).unwrap().contains("usage"));
        for usage in [
            RdpGatewayUsage::WhenDirectFails,
            RdpGatewayUsage::BypassLocal,
        ] {
            let gateway = RdpGateway {
                usage,
                ..gateway("gw", None)
            };
            let text = toml::to_string(&gateway).expect("toml");
            assert_eq!(toml::from_str::<RdpGateway>(&text).unwrap(), gateway);
        }
        let text = toml::to_string(&RdpGateway {
            usage: RdpGatewayUsage::WhenDirectFails,
            ..gateway("gw", None)
        })
        .unwrap();
        assert!(text.contains("usage = \"when_direct_fails\""), "{text}");
        assert!(toml::from_str::<RdpGateway>("host = \"gw\"\nusage = \"never\"").is_err());
    }

    #[test]
    fn the_transport_is_left_out_while_it_is_http_and_round_trips_otherwise() {
        let read: RdpGateway = toml::from_str("host = \"gw\"").expect("read");
        assert_eq!(read.transport, RdpGatewayTransport::Http);
        assert!(!toml::to_string(&read).unwrap().contains("transport"));

        let legacy = RdpGateway {
            transport: RdpGatewayTransport::RpcOverHttp,
            ..gateway("gw", None)
        };
        let text = toml::to_string(&legacy).expect("toml");
        assert!(text.contains("transport = \"rpc_over_http\""), "{text}");
        assert_eq!(toml::from_str::<RdpGateway>(&text).unwrap(), legacy);
        let json = serde_json::to_string(&legacy).expect("json");
        assert_eq!(serde_json::from_str::<RdpGateway>(&json).unwrap(), legacy);

        for bad in ["auto", "rpc", "HTTP"] {
            let text = format!("host = \"gw\"\ntransport = \"{bad}\"");
            assert!(toml::from_str::<RdpGateway>(&text).is_err(), "{bad}");
        }
    }

    #[test]
    fn private_ranges_and_dotless_names_are_local() {
        for local in [
            "10.1.2.3",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.1.1",
            "100.64.0.1",
            "100.127.255.255",
            "169.254.10.10",
            "127.0.0.1",
            "::1",
            "[::1]",
            "fd12:3456::1",
            "[fc00::7]",
            "fe80::1",
            "::ffff:10.0.0.5",
            "fileserver",
            "LOCALHOST",
        ] {
            assert!(LocalAddress::is_local(local), "{local}");
        }
        for remote in [
            "8.8.8.8",
            "172.15.0.1",
            "172.32.0.1",
            "192.169.0.1",
            "100.63.255.255",
            "100.128.0.1",
            "11.0.0.1",
            "2001:db8::1",
            "[2001:db8::1]",
            "fec0::1",
            "::ffff:8.8.8.8",
            "server.example.com",
            "server.corp",
            "server.",
            "",
            "  ",
        ] {
            assert!(!LocalAddress::is_local(remote), "{remote:?}");
        }
    }

    #[test]
    fn each_usage_picks_its_route() {
        use GatewayRoute::*;
        assert_eq!(RdpGatewayUsage::Always.route("10.0.0.1"), Gateway);
        assert_eq!(
            RdpGatewayUsage::WhenDirectFails.route("example.com"),
            DirectThenGateway
        );
        assert_eq!(RdpGatewayUsage::BypassLocal.route("10.0.0.1"), Direct);
        assert_eq!(RdpGatewayUsage::BypassLocal.route("srv"), Direct);
        assert_eq!(
            RdpGatewayUsage::BypassLocal.route("srv.example.com"),
            Gateway
        );
    }
}
