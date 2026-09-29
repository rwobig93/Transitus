use serde::{Deserialize, Serialize};

use crate::model::{credential_ref::CredentialRef, session::SessionId};

/// A proxy hop a session connects through: another session used as a jump
/// host, or a standalone HTTP/SOCKS proxy.
// Adjacently tagged (not internally tagged like `ProtocolConfig`): the
// `Session` variant's payload is a transparent id newtype, which cannot be
// merged into an internally tagged enum's map representation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value")]
pub enum ProxyRef {
    /// Chain through another session's connection (SSH ProxyJump-style).
    Session(SessionId),
    Http {
        host: String,
        port: u16,
        credential: Option<CredentialRef>,
    },
    Socks {
        host: String,
        port: u16,
        credential: Option<CredentialRef>,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_through_json() {
        let cases = [
            ProxyRef::Session(SessionId::random()),
            ProxyRef::Http {
                host: "proxy.example".into(),
                port: 8080,
                credential: Some(CredentialRef::random()),
            },
            ProxyRef::Socks {
                host: "socks.example".into(),
                port: 1080,
                credential: None,
            },
        ];

        for original in cases {
            let json = serde_json::to_string(&original).expect("serialize");
            let reconstructed: ProxyRef = serde_json::from_str(&json).expect("deserialize");
            assert_eq!(original, reconstructed);
        }
    }
}
