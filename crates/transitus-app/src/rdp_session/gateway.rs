//! RDP tabs that reach their server through an RD Gateway.
//!
//! A saved session whose resolved settings name a gateway gets a [`GatewayTarget`]. The gateway
//! is dialled directly: a session that also has a jump host or proxy of its own, or that the
//! app-wide proxy (custom, or the system's for the gateway's host) would send through a proxy,
//! is refused with [`strings::RDP_GATEWAY_WITH_HOP`] and never connected around it. Each session
//! dials through a [`GatewayLeg`]: the gateway's own certificate trust and the gateway account
//! resolved at connect (the session's account, a vault entry, or typed in the account dialog),
//! kept for its automatic reconnects and server redirections. The gateway account's password
//! stays in a [`Secret`] and every copy is wiped when dropped. RPC over HTTP signs in to the
//! gateway with a password only, so a session that would sign in to it with its smart card
//! ([`GatewayTarget::refuses_card_sign_in`]) is refused with
//! [`strings::RDP_GATEWAY_RPCH_SMART_CARD`].

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use transitus_core::logging::Secret;
use transitus_core::model::{GatewayCredential, RdpGateway, RdpGatewayTransport, RdpGatewayUsage};
use transitus_core::settings::ProxyMode;
use transitus_rdp::{CertificateTrust, Dialer, GatewayCredentials, GatewayDialer, GatewayEndpoint};

use super::account::AccountPrint;
use crate::credential_origin::InheritedUse;
use crate::session::spec::app_wide_hop;
use crate::strings;

/// The RD Gateway a target connects through.
#[derive(Clone, Debug, PartialEq)]
pub struct GatewayTarget {
    pub endpoint: GatewayEndpoint,
    /// Whose credential signs in to the gateway.
    pub credential: GatewayCredential,
    /// When connections use the gateway.
    pub usage: RdpGatewayUsage,
    /// How the gateway is spoken to.
    pub transport: RdpGatewayTransport,
    /// The credential a protocol profile gave that signs in to the gateway (the session's
    /// inherited one for "Same as the session"); the gateway certificate question names it.
    pub inherited: Option<InheritedUse>,
}

impl GatewayTarget {
    /// The gateway of a session whose own route goes through a jump host or proxy (`own_route`)
    /// or not, under the app-wide `proxy`. The error text says why the session is not connected:
    /// a gateway together with a proxy hop, or a stored gateway that cannot be dialled.
    pub fn resolve(
        gateway: &RdpGateway,
        own_route: bool,
        proxy: &ProxyMode,
        server: (&str, u16),
    ) -> Result<Self, String> {
        let endpoint = GatewayEndpoint::new(&gateway.host, gateway.port)
            .map_err(|err| strings::rdp_gateway_invalid(&err))?;
        // The gateway is dialled first, so the app-wide proxy is asked about its host.
        if own_route || app_wide_hop(proxy, endpoint.host(), endpoint.port()).is_some() {
            return Err(strings::RDP_GATEWAY_WITH_HOP.to_owned());
        }
        // A direct leg would reach the server around an app-wide proxy.
        if gateway.usage != RdpGatewayUsage::Always
            && app_wide_hop(proxy, server.0, server.1).is_some()
        {
            return Err(strings::RDP_GATEWAY_WITH_HOP.to_owned());
        }
        Ok(Self {
            endpoint,
            credential: gateway.credential,
            usage: gateway.usage,
            transport: gateway.transport,
            inherited: None,
        })
    }

    /// Whether a session that signs in with its smart card (`card_sign_in`) is refused: RPC
    /// over HTTP cannot sign in to the gateway with a card, and "Same as the session" would
    /// mean the card. Another gateway sign-in (asked or a vault entry) still connects.
    pub fn refuses_card_sign_in(&self, card_sign_in: bool) -> bool {
        card_sign_in
            && self.transport == RdpGatewayTransport::RpcOverHttp
            && self.credential == GatewayCredential::SameAsSession
    }

    /// `RD Gateway gateway -> server` for the status bar.
    pub fn route(&self, server: &str) -> String {
        strings::rdp_gateway_route(&self.endpoint.authority(), server)
    }

    /// The question line about the inherited credential that signs in to the gateway.
    pub fn sign_in_note(&self) -> Option<String> {
        InheritedUse::note_of(self.inherited.as_ref())
    }

    /// Whether `other` is the same gateway signed in to and spoken to the same way.
    pub fn same_as(&self, other: &Self) -> bool {
        self.endpoint == other.endpoint
            && self.credential == other.credential
            && self.usage == other.usage
            && self.transport == other.transport
    }
}

/// The account that signs in to an RD Gateway for one connect. `Debug` hides the password.
#[derive(Debug)]
pub struct GatewayAccount {
    account: String,
    password: Secret<String>,
}

impl GatewayAccount {
    pub fn new(account: &str, password: Secret<String>) -> Self {
        Self {
            account: account.trim().to_owned(),
            password,
        }
    }

    /// `user`, `DOMAIN\user` or `user@domain`.
    pub fn account(&self) -> &str {
        &self.account
    }

    pub(super) fn print(&self) -> AccountPrint {
        AccountPrint::of(&self.account, &self.password)
    }

    #[cfg(test)]
    pub fn password(&self) -> &str {
        self.password.expose_secret()
    }
}

/// How a session dials through its RD Gateway on every attempt, reconnects and redirections
/// included: the gateways' certificate trust, the gateway account and the client name the
/// gateway logs.
pub struct GatewayLeg {
    trust: Arc<CertificateTrust>,
    account: GatewayAccount,
    client_name: String,
}

impl fmt::Debug for GatewayLeg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GatewayLeg")
            .field("account", &self.account)
            .finish_non_exhaustive()
    }
}

impl GatewayLeg {
    pub fn new(trust: Arc<CertificateTrust>, account: GatewayAccount, client_name: String) -> Self {
        Self {
            trust,
            account,
            client_name,
        }
    }

    /// The trust the session decides gateway certificates on.
    pub fn trust(&self) -> Arc<CertificateTrust> {
        self.trust.clone()
    }

    /// Dials `host:port` as the gateway's usage says: through the gateway with this leg's account
    /// and trust, directly, or directly for at most `direct_budget` and then through the gateway.
    pub fn dialer(
        &self,
        gateway: &GatewayTarget,
        host: &str,
        port: u16,
        direct_budget: Duration,
    ) -> Dialer {
        let through = self.through(gateway, host, port);
        match gateway.usage {
            RdpGatewayUsage::Always => through,
            usage => Dialer::by_usage(
                host,
                port,
                usage,
                direct_budget,
                Dialer::tcp(host, port),
                through,
            ),
        }
    }

    fn through(&self, gateway: &GatewayTarget, host: &str, port: u16) -> Dialer {
        let password = Secret::new(self.account.password.expose_secret().clone());
        GatewayDialer::dialer(
            gateway.endpoint.clone(),
            gateway.transport,
            GatewayCredentials::new(&self.account.account, password),
            self.trust.clone(),
            self.client_name.clone(),
            host,
            port,
        )
    }
}
