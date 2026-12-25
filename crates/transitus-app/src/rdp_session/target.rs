//! What an RDP tab connects to: the key it carries ([`RdpKey`]) and the target a saved session or
//! a quick connect resolves to ([`RdpTarget`]), dialled directly, through a proxy chain or
//! through an RD Gateway.

use std::io;

use transitus_core::model::{
    ConnectAttemptsSettings, CredentialRef, GatewayCredential, ProtocolConfig, ProxyChoice,
    RdpBarPosition, RdpChannelGate, RdpGatewayUsage, RdpSecurity, RemoteDesktopUiSettings, Session,
};
use transitus_core::settings::ProxyMode;
use transitus_core::tab_title::{TabTitle, TitleContext};
use transitus_proto::transport::TransportError;
use transitus_rdp::{Connection, Dialer, sync_stream};
use transitus_ssh::jump::{ChainConnector, ProxyChain, SessionLookup};
use zeroize::Zeroizing;

use super::gateway::{GatewayLeg, GatewayTarget};
use crate::credential_origin::{InheritedCredentialPolicy, InheritedUse, Transport};
use crate::panels::session_tree::{QuickConnect, QuickProtocol};
use crate::remote_profiles::{QuickProfile, RemoteTarget, ResolvedSession};
use crate::session::ChainSource;
use crate::session::spec::{OneTimeLogin, local_username, quick_chain, remote_key, session_chain};
use crate::strings;
use crate::workspace::TabId;

remote_key! {
    /// The key an RDP tab carries as its session key.
    RdpKey: QuickProtocol::Rdp
}

impl RdpKey {
    /// The user typed with a quick connect.
    pub(super) fn quick_username(&self) -> Option<&str> {
        match self {
            Self::Quick { username, .. } => username.as_deref(),
            Self::Saved(_) => None,
        }
    }
}

/// What to connect: a saved RDP session or a quick connect.
#[derive(Clone, Debug, PartialEq)]
pub struct RdpTarget {
    pub key: RdpKey,
    pub title: String,
    pub host: String,
    pub port: u16,
    pub security: RdpSecurity,
    pub credential: Option<CredentialRef>,
    pub scale_percent: Option<u32>,
    /// The per-attempt timeout and the total attempts of a connect; the attempts also bound the
    /// reconnects after a lost connection.
    pub connect: ConnectAttemptsSettings,
    /// Jump hosts and proxies before the server (the tunnel); `None` connects directly.
    pub chain: Option<Box<ProxyChain>>,
    /// What the session's tab shows; the default profile's choice for a quick connect.
    pub tab_title: TabTitle,
    /// The name of the saved session's folder, read only when the tab title shows it.
    pub folder: Option<String>,
    /// Whether the tab shows the remote action bar's chords: the resolved unit.
    pub action_bar: bool,
    /// The edge of the display the remote action bar sits on: the resolved unit.
    pub bar_position: RdpBarPosition,
    /// The credential a protocol profile gave, always used (the certificate is checked before
    /// CredSSP or the logon); the certificate question names it and the user name stays out of
    /// the routing cookie sent before the TLS handshake.
    pub inherited_login: Option<InheritedUse>,
    /// The RD Gateway the server is reached through ([`gateway`](super::gateway)); never
    /// together with `chain`.
    pub gateway: Option<GatewayTarget>,
    /// A one-time connect: the credential it signs in with and what its tab keeps for its life
    /// (`spec::one_time`); never stored.
    pub one_time: Option<OneTimeLogin>,
}

impl RdpTarget {
    /// The target of a saved session; `None` when it is not an RDP session, an error text when
    /// it cannot be connected. `session` is resolved (every unit at its effective value, see
    /// [`ProfileInputs::resolve`](crate::remote_profiles::ProfileInputs::resolve)) and `lookup`
    /// resolves jump-host sessions the same way. While the admin policy locks the proxy
    /// (`locked_proxy`) the session's own proxy, inherited or not, is ignored and only the
    /// app-wide `proxy` applies.
    pub fn from_session<L: SessionLookup + ?Sized>(
        session: &Session,
        lookup: &L,
        proxy: &ProxyMode,
        locked_proxy: bool,
    ) -> Option<Result<Self, String>> {
        let ProtocolConfig::Rdp(rdp) = &session.protocol else {
            return None;
        };
        let settings = rdp.settings();
        let connection = session.protocol.effective_connection();
        // A gateway is dialled directly or not at all (a locked proxy refuses it too).
        let (gateway, chain) = match settings.gateway.via() {
            Some(gateway) => {
                let own_route = connection.connect_through != ProxyChoice::Direct;
                match GatewayTarget::resolve(
                    gateway,
                    own_route,
                    proxy,
                    (&rdp.host, rdp.dial_port()),
                ) {
                    Ok(gateway) => (Some(gateway), None),
                    Err(refused) => return Some(Err(refused)),
                }
            }
            None => match session_chain(session, lookup, proxy, locked_proxy) {
                Ok(chain) => (None, chain),
                Err(err) => return Some(Err(err.to_string())),
            },
        };
        Some(Ok(Self {
            key: RdpKey::Saved(session.id),
            title: session.name.clone(),
            host: rdp.host.clone(),
            port: rdp.dial_port(),
            security: settings.security,
            credential: connection.login.credential.id(),
            scale_percent: settings.scale.percent(),
            connect: rdp.connect_settings(),
            chain: chain.map(Box::new),
            tab_title: session.terminal.tab_title.clone(),
            folder: None,
            action_bar: rdp
                .action_bar
                .unwrap_or_else(|| RemoteDesktopUiSettings::builtin().action_bar),
            bar_position: settings.action_bar_position,
            inherited_login: None,
            gateway,
            one_time: None,
        }))
    }

    /// This target for a one-time connect: it signs in with `login`'s credential instead of
    /// the session's (a typed one through [`Self::typed_account`]).
    pub fn with_one_time(mut self, login: OneTimeLogin) -> Self {
        if login.credential.is_some() {
            self.credential = login.saved_credential();
            self.inherited_login = None;
        }
        self.one_time = Some(login);
        self
    }

    /// The user name (`None` when none was typed) and password typed for a one-time connect.
    pub(super) fn typed_account(&self) -> Option<(Option<&str>, &Zeroizing<String>)> {
        let login = self.one_time.as_ref()?;
        Some((login.typed_username(), login.typed_password()?))
    }

    /// Whether the tab is never saved with the layout: a one-time connect of a saved session.
    pub(super) fn is_transient(&self) -> bool {
        self.one_time.as_ref().is_some_and(|login| login.transient)
    }

    /// The question line about the inherited credential this target signs in with.
    pub(super) fn sign_in_note(&self) -> Option<String> {
        InheritedUse::note_of(self.inherited_login.as_ref())
    }

    /// A quick connect: the behaviour and port of the default profile (`defaults`), no
    /// credential or jump host; the app-wide proxy applies. A typed `user@` starts the account
    /// dialog's user field.
    pub fn quick(
        request: &QuickConnect,
        defaults: &QuickProfile,
        proxy: &ProxyMode,
    ) -> Option<Result<Self, String>> {
        if request.protocol != QuickProtocol::Rdp {
            return None;
        }
        if let Some(reason) = defaults.newer_version_block() {
            return Some(Err(reason.to_owned()));
        }
        let port = defaults.port(request.port);
        let chain = match quick_chain(&request.host, port, proxy) {
            Ok(chain) => chain,
            Err(err) => return Some(Err(err.to_string())),
        };
        let settings = defaults.rdp();
        let title = QuickConnect {
            port,
            ..request.clone()
        }
        .title();
        Some(Ok(Self {
            key: RdpKey::Quick {
                host: request.host.clone(),
                port,
                username: request.username.clone(),
            },
            title,
            host: request.host.clone(),
            port,
            security: settings.security,
            credential: None,
            scale_percent: settings.scale.percent(),
            connect: defaults.connect(),
            chain: chain.map(Box::new),
            tab_title: defaults.tab_title(),
            folder: None,
            action_bar: defaults.action_bar(),
            bar_position: settings.action_bar_position,
            inherited_login: None,
            gateway: None,
            one_time: None,
        }))
    }

    /// The properties the tab title can show; `user` is the account the connection signs in with.
    pub fn title_context(&self, user: &str) -> TitleContext {
        TitleContext {
            session: self.title.clone(),
            host: Some(self.host.clone()),
            port: Some(self.port),
            user: Some(user.to_owned()),
            protocol: "rdp",
            folder: self.folder.clone(),
            title: None,
        }
    }

    /// `host:port` for dialogs and the status bar.
    pub fn endpoint(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    /// Opens the byte stream of every connection attempt: direct TCP, the chain through
    /// `chains` (the hops log in as the local user and ask their prompts for `tab`), or the RD
    /// Gateway through `gateway`, the session's gateway leg; a target with a gateway and no leg
    /// is not dialled at all. The server is still addressed by `host`, so certificate pins and
    /// NLA are not tied to the tunnel.
    pub fn dialer(
        &self,
        chains: Option<&ChainSource>,
        tab: TabId,
        gateway: Option<&GatewayLeg>,
    ) -> Result<Dialer, String> {
        if let Some(target) = &self.gateway {
            let leg = gateway.ok_or_else(|| strings::SESSION_NOT_AVAILABLE.to_owned())?;
            return Ok(leg.dialer(
                target,
                &self.host,
                self.port,
                self.connect.per_attempt() / 2,
            ));
        }
        let Some(chain) = &self.chain else {
            return Ok(Dialer::tcp(self.host.clone(), self.port));
        };
        let connector = chains
            .and_then(|chains| chains(&local_username(), Some(tab)))
            .ok_or_else(|| strings::SESSION_NOT_AVAILABLE.to_owned())?;
        Ok(Self::chain_dialer(connector, ProxyChain::clone(chain)))
    }

    /// A dialer that opens `chain` anew for each attempt, reconnects included. A tunnel has no
    /// local socket address, so the server is told an unspecified one.
    /// A server redirection is followed through the same hops to the new destination (the system
    /// proxy bypass list is not asked again for it).
    pub fn chain_dialer(connector: ChainConnector, chain: ProxyChain) -> Dialer {
        let destination = chain.destination();
        let (host, port) = (destination.host.clone(), destination.port);
        Dialer::routed(host, port, move |host, port| {
            let connector = connector.clone();
            let destination = chain.destination();
            let chain = if (destination.host.as_str(), destination.port) == (host, port) {
                Ok(chain.clone())
            } else {
                ProxyChain::new(chain.hops().to_vec(), host, port)
            };
            Box::pin(async move {
                let chain = chain.map_err(io::Error::other)?;
                let tunnel = connector
                    .open(&chain)
                    .await
                    .map_err(|error| TransportError::from(error).into_io())?;
                Ok(Connection::tunnelled(sync_stream(tunnel)))
            })
        })
    }

    /// `hop -> hop -> server` when the connection goes through a chain, `RD Gateway gateway ->
    /// server` through a gateway.
    pub fn route(&self) -> Option<String> {
        if let Some(gateway) = &self.gateway {
            return Some(gateway.route(&self.endpoint()));
        }
        self.chain.as_deref().map(ProxyChain::describe)
    }

    /// Whether `other` connects the same way: the same endpoint, security mode, route, gateway
    /// and reconnect count.
    pub fn connects_like(&self, other: &Self) -> bool {
        self.host == other.host
            && self.port == other.port
            && self.security == other.security
            && self.chain == other.chain
            && self.same_gateway(other)
            && self.connect == other.connect
    }

    /// This target under the admin policy `gate`: refused when the policy requires an RD Gateway and
    /// the session has none, and sent through the gateway on every connection when it does.
    pub fn under(mut self, gate: &RdpChannelGate) -> Result<Self, &'static str> {
        if !gate.permits_route(self.gateway.is_some()) {
            return Err(strings::RDP_GATEWAY_REQUIRED);
        }
        if let Some(gateway) = &mut self.gateway
            && gate.gateway_required
        {
            gateway.usage = RdpGatewayUsage::Always;
        }
        Ok(self)
    }

    /// Whether `other` goes through the same RD Gateway signed in to the same way, or neither
    /// has one.
    pub fn same_gateway(&self, other: &Self) -> bool {
        match (&self.gateway, &other.gateway) {
            (Some(ours), Some(theirs)) => ours.same_as(theirs),
            (None, None) => true,
            _ => false,
        }
    }

    /// Takes `other`'s endpoint, security mode, route and connect attempts (what an automatic
    /// reconnect applies); the names, the credential, where it came from and the display scale
    /// stay.
    pub fn follow(&mut self, other: &Self) {
        self.host.clone_from(&other.host);
        self.port = other.port;
        self.security = other.security;
        self.chain.clone_from(&other.chain);
        self.connect = other.connect.clone();
    }
}

impl RemoteTarget for RdpTarget {
    /// The target of `resolved`, with what of its login (and of its gateway's) a protocol
    /// profile gave; `None` when it is not an RDP session.
    fn from_resolved(
        resolved: &ResolvedSession,
        proxy: &ProxyMode,
        locked_proxy: bool,
    ) -> Option<Result<Self, String>> {
        let target = Self::from_session(
            &resolved.saved.session,
            &resolved.lookup(),
            proxy,
            locked_proxy,
        )?;
        if let Some(reason) = resolved.newer_version_block() {
            return Some(Err(reason.to_owned()));
        }
        let inherited =
            InheritedCredentialPolicy::decide(Transport::Rdp, resolved.inherited_login.clone());
        Some(target.map(|mut target| {
            if let Some(gateway) = &mut target.gateway {
                gateway.inherited = match gateway.credential {
                    GatewayCredential::SameAsSession => inherited.clone(),
                    GatewayCredential::Use(_) => InheritedCredentialPolicy::decide(
                        Transport::Rdp,
                        resolved.inherited_gateway.clone(),
                    ),
                    GatewayCredential::Ask => None,
                };
            }
            Self {
                inherited_login: inherited,
                ..target
            }
        }))
    }

    fn set_folder(&mut self, folder: Option<String>) {
        self.folder = folder;
    }

    fn set_action_bar(&mut self, action_bar: bool) {
        self.action_bar = action_bar;
    }
}
