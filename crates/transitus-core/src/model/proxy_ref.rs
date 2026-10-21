use serde::{Deserialize, Serialize};

use crate::model::inherit::{Wire, wire_json_schema};
use crate::model::{credential_ref::CredentialRef, session::SessionId};

/// A proxy hop a session connects through: another session used as a jump
/// host, or a standalone HTTP/SOCKS proxy.
// Adjacently tagged (not internally tagged like `ProtocolConfig`): the
// `Session` variant's payload is a transparent id newtype, which cannot be
// merged into an internally tagged enum's map representation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
#[serde(tag = "kind", content = "value")]
pub enum ProxyRef {
    /// Chain through another session's connection (SSH ProxyJump-style).
    Session(SessionId),
    Http {
        host: String,
        port: u16,
        credential: Option<CredentialRef>,
        /// Proxy user name; the vault entry in `credential` holds the password.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        username: Option<String>,
    },
    Socks {
        host: String,
        port: u16,
        credential: Option<CredentialRef>,
        /// Proxy user name (SOCKS5) or user id (SOCKS4/4a).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        username: Option<String>,
        #[serde(default, skip_serializing_if = "SocksVersion::is_default")]
        version: SocksVersion,
    },
}

/// The connect-through unit: connect directly, or through this hop.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProxyChoice {
    Direct,
    Via(ProxyRef),
}

// Wire: "direct" or the `ProxyRef` `{ kind, value }` table; v1 stores the table, or no key for
// "direct". A session file written before protocol profiles must stay readable by the previous
// build.
impl Serialize for ProxyChoice {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Direct => serializer.serialize_str("direct"),
            Self::Via(proxy) => proxy.serialize(serializer),
        }
    }
}

impl<'de> Deserialize<'de> for ProxyChoice {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Ok(
            match Wire::<ProxyRef, ProxyRef>::read(
                deserializer,
                Some("direct"),
                "\"direct\" or a proxy table",
            )? {
                Wire::Keyword => Self::Direct,
                Wire::Scalar(proxy) | Wire::Table(proxy) => Self::Via(proxy),
            },
        )
    }
}

wire_json_schema!(ProxyChoice, Some("direct"), ProxyRef);

impl From<ProxyRef> for ProxyChoice {
    fn from(proxy: ProxyRef) -> Self {
        Self::Via(proxy)
    }
}

impl ProxyChoice {
    /// The hop connected through; `None` connects directly.
    pub fn via(&self) -> Option<&ProxyRef> {
        match self {
            Self::Direct => None,
            Self::Via(proxy) => Some(proxy),
        }
    }
}

/// The SOCKS protocol version a [`ProxyRef::Socks`] hop speaks.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum SocksVersion {
    #[default]
    V5,
    /// IPv4 targets only, a user id but no password.
    V4,
    /// SOCKS4 plus host names resolved by the proxy.
    V4a,
}

impl SocksVersion {
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }

    /// SOCKS4 and 4a carry a user id but no password.
    pub fn has_password(self) -> bool {
        self == Self::V5
    }

    /// A SOCKS4/4a proxy has no password, so a vault credential cannot be used with it.
    pub fn check_credential(self, has_credential: bool) -> Result<(), ProxyRefError> {
        if has_credential && !self.has_password() {
            return Err(ProxyRefError::NoPasswordInSocks4(self));
        }
        Ok(())
    }
}

/// Longest proxy user name, in bytes (the SOCKS5 and SOCKS4 limit).
pub const MAX_PROXY_USERNAME_LEN: usize = 255;

/// Why a [`ProxyRef`] cannot be used.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ProxyRefError {
    #[error("the proxy user name is longer than {MAX_PROXY_USERNAME_LEN} bytes")]
    UsernameTooLong,
    #[error("the proxy user name contains a control character")]
    UsernameControl,
    #[error("{0:?} proxies carry no password, so a credential cannot be used")]
    NoPasswordInSocks4(SocksVersion),
}

impl ProxyRefError {
    /// Checks a proxy user name: at most 255 bytes, no control characters.
    pub fn check_username(name: &str) -> Result<(), Self> {
        if name.len() > MAX_PROXY_USERNAME_LEN {
            return Err(Self::UsernameTooLong);
        }
        if name.chars().any(char::is_control) {
            return Err(Self::UsernameControl);
        }
        Ok(())
    }
}

impl ProxyRef {
    pub fn http(host: impl Into<String>, port: u16, credential: Option<CredentialRef>) -> Self {
        Self::Http {
            host: host.into(),
            port,
            credential,
            username: None,
        }
    }

    /// A SOCKS5 proxy; set `version` for SOCKS4/4a.
    pub fn socks(host: impl Into<String>, port: u16, credential: Option<CredentialRef>) -> Self {
        Self::Socks {
            host: host.into(),
            port,
            credential,
            username: None,
            version: SocksVersion::default(),
        }
    }

    /// The vault entry holding the proxy's password; a session hop has none.
    pub fn credential(&self) -> Option<CredentialRef> {
        match self {
            Self::Session(_) => None,
            Self::Http { credential, .. } | Self::Socks { credential, .. } => *credential,
        }
    }

    /// The proxy user name, if one is set.
    pub fn username(&self) -> Option<&str> {
        match self {
            Self::Session(_) => None,
            Self::Http { username, .. } | Self::Socks { username, .. } => username.as_deref(),
        }
    }

    /// Checks the user name (at most 255 bytes, no control characters) and that a SOCKS4/4a
    /// proxy has no credential.
    pub fn validate(&self) -> Result<(), ProxyRefError> {
        if let Some(name) = self.username() {
            ProxyRefError::check_username(name)?;
        }
        match self {
            Self::Socks {
                credential,
                version,
                ..
            } => version.check_credential(credential.is_some()),
            _ => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    struct Holder {
        proxy: ProxyRef,
    }

    fn socks(version: SocksVersion, credential: Option<CredentialRef>) -> ProxyRef {
        ProxyRef::Socks {
            host: "socks.example".into(),
            port: 1080,
            credential,
            username: Some("alice".into()),
            version,
        }
    }

    #[test]
    fn round_trips_through_json() {
        let cases = [
            ProxyRef::Session(SessionId::random()),
            ProxyRef::http("proxy.example", 8080, Some(CredentialRef::random())),
            ProxyRef::socks("socks.example", 1080, None),
            ProxyRef::Http {
                host: "proxy.example".into(),
                port: 8080,
                credential: Some(CredentialRef::random()),
                username: Some("alice".into()),
            },
            socks(SocksVersion::V4a, None),
            socks(SocksVersion::V5, Some(CredentialRef::random())),
        ];

        for original in cases {
            let json = serde_json::to_string(&original).expect("serialize");
            let reconstructed: ProxyRef = serde_json::from_str(&json).expect("deserialize");
            assert_eq!(original, reconstructed);
        }
    }

    #[test]
    fn new_fields_round_trip_through_toml() {
        for proxy in [
            socks(SocksVersion::V4, None),
            socks(SocksVersion::V4a, None),
            socks(SocksVersion::V5, Some(CredentialRef::random())),
        ] {
            let original = Holder { proxy };
            let text = toml::to_string(&original).expect("serialize");
            assert_eq!(toml::from_str::<Holder>(&text).expect("load"), original);
        }
    }

    #[test]
    fn proxies_saved_before_username_and_version_load_with_defaults() {
        let credential = CredentialRef::random();
        let http = format!(
            "[proxy]\nkind = \"Http\"\n[proxy.value]\nhost = \"p.example\"\nport = 8080\ncredential = {}\n",
            serde_json::to_string(&credential).expect("id"),
        );
        let loaded: Holder = toml::from_str(&http).expect("old http proxy");
        assert_eq!(
            loaded.proxy,
            ProxyRef::http("p.example", 8080, Some(credential))
        );

        let socks = "[proxy]\nkind = \"Socks\"\n[proxy.value]\nhost = \"s.example\"\nport = 1080\n";
        let loaded: Holder = toml::from_str(socks).expect("old socks proxy");
        assert_eq!(loaded.proxy, ProxyRef::socks("s.example", 1080, None));
        // Defaults are not written back, so an unchanged proxy stays readable by an old build.
        let text = toml::to_string(&loaded).expect("serialize");
        assert!(
            !text.contains("username") && !text.contains("version"),
            "{text}"
        );
    }

    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    struct ChoiceHolder {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        proxy: Option<ProxyChoice>,
    }

    #[test]
    fn a_proxy_choice_is_direct_or_the_v1_table() {
        let direct = ChoiceHolder {
            proxy: Some(ProxyChoice::Direct),
        };
        let text = toml::to_string(&direct).expect("toml");
        assert_eq!(text, "proxy = \"direct\"\n");
        assert_eq!(toml::from_str::<ChoiceHolder>(&text).expect("load"), direct);
        let json = serde_json::to_string(&direct).expect("json");
        assert_eq!(json, r#"{"proxy":"direct"}"#);
        assert_eq!(
            serde_json::from_str::<ChoiceHolder>(&json).expect("load"),
            direct
        );

        for proxy in [
            ProxyRef::Session(SessionId::random()),
            ProxyRef::Http {
                host: "proxy.example".into(),
                port: 8080,
                credential: Some(CredentialRef::random()),
                username: Some("alice".into()),
            },
            socks(SocksVersion::V4a, None),
        ] {
            let v1 = Holder {
                proxy: proxy.clone(),
            };
            let via = ChoiceHolder {
                proxy: Some(ProxyChoice::Via(proxy)),
            };
            let v1_toml = toml::to_string(&v1).expect("v1 toml");
            assert_eq!(
                toml::from_str::<ChoiceHolder>(&v1_toml).expect("v1 table"),
                via
            );
            assert_eq!(toml::to_string(&via).expect("toml"), v1_toml);
            let v1_json = serde_json::to_string(&v1).expect("v1 json");
            assert_eq!(
                serde_json::from_str::<ChoiceHolder>(&v1_json).expect("v1 object"),
                via
            );
            assert_eq!(serde_json::to_string(&via).expect("json"), v1_json);
        }

        let unset: ChoiceHolder = toml::from_str("").expect("missing key");
        assert_eq!(unset.proxy, None);
        assert_eq!(toml::to_string(&unset).expect("toml"), "");
        assert_eq!(serde_json::to_string(&unset).expect("json"), "{}");
        assert!(toml::from_str::<ChoiceHolder>("proxy = \"Direct\"").is_err());
    }

    #[test]
    fn validation_rejects_bad_user_names_and_socks4_credentials() {
        let named = |name: &str| ProxyRef::Http {
            host: "p".into(),
            port: 1,
            credential: None,
            username: Some(name.into()),
        };
        assert_eq!(named("alice").validate(), Ok(()));
        assert_eq!(named(&"a".repeat(255)).validate(), Ok(()));
        assert_eq!(
            named(&"a".repeat(256)).validate(),
            Err(ProxyRefError::UsernameTooLong)
        );
        assert_eq!(
            named("al\nice").validate(),
            Err(ProxyRefError::UsernameControl)
        );
        assert_eq!(
            socks(SocksVersion::V4, Some(CredentialRef::random())).validate(),
            Err(ProxyRefError::NoPasswordInSocks4(SocksVersion::V4))
        );
        assert_eq!(
            socks(SocksVersion::V4a, Some(CredentialRef::random())).validate(),
            Err(ProxyRefError::NoPasswordInSocks4(SocksVersion::V4a))
        );
        assert_eq!(socks(SocksVersion::V4a, None).validate(), Ok(()));
        assert_eq!(
            socks(SocksVersion::V5, Some(CredentialRef::random())).validate(),
            Ok(())
        );
        assert_eq!(ProxyRef::Session(SessionId::random()).validate(), Ok(()));
    }
}
