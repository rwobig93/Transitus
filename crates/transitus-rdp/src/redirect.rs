//! Server Redirection (MS-RDPBCGR 2.2.13), the decision logic: where a Server Redirection PDU
//! sends the client and what it carries along. A load-balanced deployment (an RD Connection
//! Broker in front of session hosts) redirects during the connect or in the middle of a session.
//!
//! The PDU's own certificate for the target is never trusted: the target is checked like any
//! server before credentials go to it (see `tls`).

use std::fmt;

use ironrdp_pdu::gcc::{ClientClusterData, RedirectionFlags, RedirectionVersion};
use ironrdp_pdu::nego::MAX_ROUTING_TOKEN_LENGTH;
use ironrdp_pdu::rdp::server_redirection::{ServerRedirectionFlags, ServerRedirectionPdu};

use crate::config::endpoint_of;
use crate::error::RdpError;

/// Redirects followed in a row before the connection fails: one broker hop is normal, three
/// leave room for a nested broker.
pub(crate) const MAX_REDIRECTS: u32 = 3;

/// Where one Server Redirection PDU sends the client, and what the next connection carries.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct RedirectHop {
    pub host: String,
    pub port: u16,
    /// Sent instead of the user name cookie in the X.224 Connection Request.
    pub routing_token: Option<String>,
    /// The session the target reattaches, announced in the Client Cluster Data.
    pub session_id: u32,
    pub username: Option<String>,
    pub domain: Option<String>,
    /// Sent in the Client Info PDU in place of the password; the password still signs in CredSSP.
    pub password_cookie: Option<Vec<u8>>,
}

impl fmt::Debug for RedirectHop {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RedirectHop")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("routing_token", &self.routing_token)
            .field("session_id", &self.session_id)
            .field("username", &self.username)
            .field("domain", &self.domain)
            .field(
                "password_cookie",
                &self.password_cookie.as_ref().map(Vec::len),
            )
            .finish()
    }
}

impl RedirectHop {
    /// The hop `pdu` asks for, from the connection to `current_host:current_port`.
    pub(crate) fn from_pdu(
        pdu: &ServerRedirectionPdu,
        current_host: &str,
        current_port: u16,
    ) -> Result<Self, RdpError> {
        let routing_token = pdu
            .load_balance_info
            .as_deref()
            .map(Self::token)
            .transpose()?
            .flatten();
        let target = [
            pdu.target_fqdn.as_deref(),
            pdu.target_net_address.as_deref(),
        ]
        .into_iter()
        .chain(
            pdu.target_net_addresses
                .iter()
                .flatten()
                .map(String::as_str)
                .map(Some),
        )
        .flatten()
        .map(trim_nul)
        .find(|host| !host.is_empty());
        // A token alone sends the client back to the farm address it came from.
        let host = match (target, &routing_token) {
            (Some(host), _) => host.to_owned(),
            (None, Some(_)) => current_host.to_owned(),
            (None, None) => {
                return Err(RdpError::Protocol(
                    "server redirection without a target".into(),
                ));
            }
        };
        let password_cookie = pdu.password.clone().filter(|cookie| {
            let encrypted = pdu
                .flags
                .contains(ServerRedirectionFlags::PASSWORD_IS_PK_ENCRYPTED);
            if encrypted {
                tracing::debug!(
                    length = cookie.len(),
                    "a public key encrypted redirect password is not supported, dropped"
                );
            }
            !encrypted
        });
        Ok(Self {
            host,
            port: current_port,
            routing_token,
            session_id: pdu.session_id,
            username: pdu.username.as_deref().map(trim_nul).map(str::to_owned),
            domain: pdu.domain.as_deref().map(trim_nul).map(str::to_owned),
            password_cookie,
        })
    }

    /// The routing token in `load_balance_info`: printable ASCII within the X.224 limit, its
    /// trailing CRLF removed; `None` for an empty one.
    fn token(load_balance_info: &[u8]) -> Result<Option<String>, RdpError> {
        let bytes = load_balance_info
            .strip_suffix(b"\r\n")
            .unwrap_or(load_balance_info);
        if bytes.is_empty() {
            return Ok(None);
        }
        if bytes.len() > MAX_ROUTING_TOKEN_LENGTH
            || !bytes.iter().all(|byte| (0x20..=0x7E).contains(byte))
        {
            return Err(RdpError::Protocol(
                "server redirection with an unusable routing token".into(),
            ));
        }
        Ok(Some(String::from_utf8_lossy(bytes).into_owned()))
    }

    /// `host:port` for messages and the certificate pin.
    pub(crate) fn endpoint(&self) -> String {
        endpoint_of(&self.host, self.port)
    }

    /// The Client Cluster Data of a connection to this hop: the redirected session, if any.
    pub(crate) fn cluster_data(hop: Option<&Self>) -> ClientClusterData {
        let mut flags = RedirectionFlags::REDIRECTION_SUPPORTED;
        let redirected_session_id = hop.map_or(0, |hop| hop.session_id);
        if hop.is_some() {
            flags |= RedirectionFlags::REDIRECTED_SESSION_FIELD_VALID;
        }
        ClientClusterData {
            flags,
            redirection_version: RedirectionVersion::V6,
            redirected_session_id,
        }
    }
}

fn trim_nul(text: &str) -> &str {
    text.trim_end_matches('\0')
}

/// How many redirects the current connect chain followed.
#[derive(Debug, Default)]
pub(crate) struct RedirectChain {
    followed: u32,
}

impl RedirectChain {
    /// The hop `pdu` asks for, counted; fails once [`MAX_REDIRECTS`] are used up.
    pub(crate) fn follow(
        &mut self,
        pdu: &ServerRedirectionPdu,
        current_host: &str,
        current_port: u16,
    ) -> Result<RedirectHop, RdpError> {
        if self.followed >= MAX_REDIRECTS {
            return Err(RdpError::Protocol(format!(
                "the server redirected the connection more than {MAX_REDIRECTS} times"
            )));
        }
        let hop = RedirectHop::from_pdu(pdu, current_host, current_port)?;
        self.followed = self.followed.saturating_add(1);
        Ok(hop)
    }

    /// Starts a new chain: a connection drew the desktop, or the attempt was given up.
    pub(crate) fn reset(&mut self) {
        self.followed = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pdu() -> ServerRedirectionPdu {
        ServerRedirectionPdu {
            session_id: 7,
            ..ServerRedirectionPdu::default()
        }
    }

    fn hop(pdu: &ServerRedirectionPdu) -> Result<RedirectHop, RdpError> {
        RedirectHop::from_pdu(pdu, "farm", 3390)
    }

    #[test]
    fn the_fqdn_is_preferred_over_the_net_address() {
        let pdu = ServerRedirectionPdu {
            target_fqdn: Some("host1.corp.example\0".into()),
            target_net_address: Some("10.0.0.5".into()),
            target_net_addresses: Some(vec!["10.0.0.6".into()]),
            ..pdu()
        };

        let hop = hop(&pdu).expect("hop");

        assert_eq!(hop.endpoint(), "host1.corp.example:3390");
        assert_eq!(hop.session_id, 7);
    }

    #[test]
    fn the_net_address_then_the_address_list_stand_in_for_a_missing_fqdn() {
        let single = ServerRedirectionPdu {
            target_net_address: Some("10.0.0.5".into()),
            target_net_addresses: Some(vec!["10.0.0.6".into()]),
            ..pdu()
        };
        let list = ServerRedirectionPdu {
            target_net_address: Some("\0".into()),
            target_net_addresses: Some(vec!["10.0.0.6".into(), "10.0.0.7".into()]),
            ..pdu()
        };

        assert_eq!(hop(&single).expect("hop").host, "10.0.0.5");
        assert_eq!(hop(&list).expect("hop").host, "10.0.0.6");
    }

    #[test]
    fn a_netbios_name_alone_with_a_token_goes_back_to_the_current_host() {
        let pdu = ServerRedirectionPdu {
            target_netbios_name: Some("HOST1".into()),
            load_balance_info: Some(b"Cookie: msts=123.456.0000\r\n".to_vec()),
            ..pdu()
        };

        let hop = hop(&pdu).expect("hop");

        assert_eq!((hop.host.as_str(), hop.port), ("farm", 3390));
        assert_eq!(
            hop.routing_token.as_deref(),
            Some("Cookie: msts=123.456.0000")
        );
    }

    #[test]
    fn a_redirect_without_target_and_token_fails() {
        let nothing = pdu();
        let netbios = ServerRedirectionPdu {
            target_netbios_name: Some("HOST1".into()),
            ..pdu()
        };

        for pdu in [nothing, netbios] {
            let error = hop(&pdu).expect_err("no target");
            assert!(
                matches!(&error, RdpError::Protocol(reason) if reason.contains("without a target")),
                "{error:?}"
            );
        }
    }

    #[test]
    fn a_token_must_be_printable_ascii_within_the_limit() {
        let with = |info: Vec<u8>| ServerRedirectionPdu {
            target_fqdn: Some("h".into()),
            load_balance_info: Some(info),
            ..pdu()
        };

        assert_eq!(
            hop(&with(b"tok".to_vec()))
                .expect("plain")
                .routing_token
                .as_deref(),
            Some("tok"),
            "the CRLF is optional"
        );
        assert_eq!(
            hop(&with(b"\r\n".to_vec())).expect("empty").routing_token,
            None
        );
        assert!(hop(&with(b"to\x01k\r\n".to_vec())).is_err());
        assert!(hop(&with("tökén\r\n".as_bytes().to_vec())).is_err());
        assert!(
            hop(&with(vec![b'a'; MAX_ROUTING_TOKEN_LENGTH]))
                .is_ok_and(|hop| hop.routing_token.is_some())
        );
        assert!(hop(&with(vec![b'a'; MAX_ROUTING_TOKEN_LENGTH + 1])).is_err());
    }

    #[test]
    fn the_redirected_account_is_taken_when_named() {
        let pdu = ServerRedirectionPdu {
            target_fqdn: Some("h".into()),
            username: Some("alice\0".into()),
            domain: Some("CORP\0".into()),
            ..pdu()
        };
        let named = hop(&pdu).expect("hop");
        let unnamed = hop(&ServerRedirectionPdu {
            username: None,
            domain: None,
            ..pdu
        })
        .expect("hop");

        assert_eq!(named.username.as_deref(), Some("alice"));
        assert_eq!(named.domain.as_deref(), Some("CORP"));
        assert_eq!((unnamed.username, unnamed.domain), (None, None));
    }

    #[test]
    fn a_password_cookie_is_kept_unless_it_is_public_key_encrypted() {
        let with = |flags: ServerRedirectionFlags| ServerRedirectionPdu {
            target_fqdn: Some("h".into()),
            password: Some(vec![1, 2, 3, 4]),
            flags,
            ..pdu()
        };

        let plain = hop(&with(ServerRedirectionFlags::PASSWORD)).expect("hop");
        let encrypted = hop(&with(
            ServerRedirectionFlags::PASSWORD | ServerRedirectionFlags::PASSWORD_IS_PK_ENCRYPTED,
        ))
        .expect("hop");

        assert_eq!(plain.password_cookie.as_deref(), Some(&[1, 2, 3, 4][..]));
        assert_eq!(encrypted.password_cookie, None);
    }

    #[test]
    fn the_debug_output_never_shows_the_cookie_bytes() {
        let hop = RedirectHop {
            password_cookie: Some(vec![0xDE, 0xAD, 0xBE, 0xEF, 0x99]),
            ..hop(&ServerRedirectionPdu {
                target_fqdn: Some("h".into()),
                ..pdu()
            })
            .expect("hop")
        };

        let text = format!("{hop:?}");

        assert!(text.contains("password_cookie: Some(5)"), "{text}");
        assert!(!text.contains("222") && !text.contains("DE"), "{text}");
    }

    #[test]
    fn the_cluster_data_announces_redirection_and_the_redirected_session() {
        let first = RedirectHop::cluster_data(None);
        let redirected = RedirectHop::cluster_data(Some(&RedirectHop {
            session_id: 9,
            ..hop(&ServerRedirectionPdu {
                target_fqdn: Some("h".into()),
                ..pdu()
            })
            .expect("hop")
        }));

        assert_eq!(first.flags, RedirectionFlags::REDIRECTION_SUPPORTED);
        assert_eq!(first.redirected_session_id, 0);
        assert_eq!(
            redirected.flags,
            RedirectionFlags::REDIRECTION_SUPPORTED
                | RedirectionFlags::REDIRECTED_SESSION_FIELD_VALID
        );
        assert_eq!(redirected.redirected_session_id, 9);
        assert_eq!(redirected.redirection_version, RedirectionVersion::V6);
    }

    #[test]
    fn the_fourth_redirect_of_a_chain_fails_and_a_reset_starts_a_new_one() {
        let pdu = ServerRedirectionPdu {
            target_fqdn: Some("h".into()),
            ..pdu()
        };
        let mut chain = RedirectChain::default();

        for _ in 0..MAX_REDIRECTS {
            chain.follow(&pdu, "farm", 3389).expect("within the limit");
        }
        let error = chain.follow(&pdu, "farm", 3389).expect_err("one too many");
        assert!(
            matches!(&error, RdpError::Protocol(reason) if reason.contains("more than 3 times")),
            "{error:?}"
        );

        chain.reset();
        chain.follow(&pdu, "farm", 3389).expect("a new chain");
    }
}
