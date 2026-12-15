use std::sync::Arc;

use rsa::PrivateKey as RsaPrivateKey;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use super::classification::{Classification, NegotiatedSecurity};
use super::credentials::Credentials;
use super::ra2::{self, Ra2Variant};
use super::stream::SecureStream;
use super::trust::{ServerIdentity, ServerTrust, UnverifiedLogin};
use super::{
    ARD_ID, MS_LOGON_II_ID, NONE_ID, SecurityRegistry, TIGHT_ID, VENCRYPT_ID, VNC_AUTH_ID, ard,
    ms_logon_ii, security_type_name, tight, vencrypt,
};
use crate::client::{RfbClient, read_security_offer, read_security_result};
use crate::error::{LeftOut, LeftOutBecause, RfbError};
use crate::handshake::{Handshake, expects_security_result};
use crate::session::SessionState;

/// Runs the version and security handshake for every implemented security type (the dispatch
/// arms the [`RfbClient::handshake`] lacks) and returns the upgraded stream.
///
/// ```ignore
/// let negotiated = SecurityNegotiator::new("vnc.example", 5900)
///     .with_credentials(Credentials::new().with_password(secret))
///     .with_trust(trust) // pin store + prompter; the default fails closed
///     .negotiate(tcp)
///     .await?;
/// let warn = negotiated.classification().is_unencrypted();
/// let mut client = negotiated.into_client();
/// let init = client.init(true).await?;
/// ```
#[derive(Clone)]
pub struct SecurityNegotiator {
    host: String,
    port: u16,
    credentials: Credentials,
    trust: ServerTrust,
    registry: SecurityRegistry,
    allow_plaintext_credentials: bool,
    guard_unverified: bool,
    ra2_client_key: Option<Arc<RsaPrivateKey>>,
}

impl SecurityNegotiator {
    /// `host` is the TLS server name and, with `port`, the key for pinned identities. Starts
    /// with [`SecurityRegistry::with_extended`], no credentials and the fail-closed default
    /// [`ServerTrust`].
    pub fn new(host: impl Into<String>, port: u16) -> Self {
        Self {
            host: host.into(),
            port,
            credentials: Credentials::new(),
            trust: ServerTrust::default(),
            registry: SecurityRegistry::with_extended(),
            allow_plaintext_credentials: false,
            guard_unverified: false,
            ra2_client_key: None,
        }
    }

    pub fn with_credentials(mut self, credentials: Credentials) -> Self {
        self.credentials = credentials;
        self
    }

    pub fn with_trust(mut self, trust: ServerTrust) -> Self {
        self.trust = trust;
        self
    }

    /// `true` while the server identity question waits on the user.
    pub(crate) fn prompting(&self) -> tokio::sync::watch::Receiver<bool> {
        self.trust.prompting()
    }

    /// Restricts or extends the negotiable types (e.g. a user pinning one type).
    pub fn with_registry(mut self, registry: SecurityRegistry) -> Self {
        self.registry = registry;
        self
    }

    /// Opt in to VeNCrypt Plain (256), which sends the password in cleartext. Off by default.
    pub fn allow_plaintext_credentials(mut self, allow: bool) -> Self {
        self.allow_plaintext_credentials = allow;
        self
    }

    /// Guards an automatic choice of security type against downgrades. Once the trust store
    /// pins a TLS certificate or RA2 key for this host and port, only types that check that
    /// identity are negotiated (VeNCrypt without Plain, RA2), and a server offering none of
    /// them fails with [`RfbError::DowngradeRefused`]. Without a pin, the password goes over a
    /// type that does not check the server only after
    /// [`super::IdentityPrompter::confirm_unverified_login`] agrees. Off by default.
    pub fn guard_unverified_servers(mut self, guard: bool) -> Self {
        self.guard_unverified = guard;
        self
    }

    /// Reuses a client RSA key for RA2 instead of generating a 2048-bit key per connection
    /// (tests; or callers that amortise key generation at the cost of forward secrecy).
    pub fn with_ra2_client_key(mut self, key: Arc<RsaPrivateKey>) -> Self {
        self.ra2_client_key = Some(key);
        self
    }

    /// The types this negotiation may choose from: all registered ones, or only those that
    /// check the server's identity when the guard is on and that identity is pinned.
    fn allowed(&self) -> Allowed {
        let pinned = self.guard_unverified && self.trust.pins_identity(&self.host, self.port);
        let registry = if pinned {
            self.registry.authenticating()
        } else {
            self.registry.clone()
        };
        Allowed { registry, pinned }
    }

    /// `allowed` minus types whose credentials are missing, so the negotiation does not pick a
    /// type it cannot complete.
    fn usable_registry(&self, allowed: &SecurityRegistry) -> SecurityRegistry {
        let mut registry = allowed.clone();
        let password = self.credentials.has_password();
        if !password {
            registry.remove(VNC_AUTH_ID);
            for variant in Ra2Variant::ALL {
                registry.remove(variant.id());
            }
        }
        if !(password && self.credentials.has_username()) {
            registry.remove(ARD_ID);
            registry.remove(MS_LOGON_II_ID);
        }
        registry
    }

    /// `error` as the downgrade it is when a pinned server offers no type that checks its
    /// identity, as the password question when the offer holds a type that only the missing
    /// password kept out of the choice, else with why each offered type was left out.
    fn explain_no_choice(&self, error: RfbError, allowed: &Allowed) -> RfbError {
        match error {
            RfbError::NoCommonSecurityType { offered, .. }
                if allowed.pinned && allowed.registry.choose(&offered).is_none() =>
            {
                RfbError::DowngradeRefused
            }
            RfbError::NoCommonSecurityType { offered, .. }
                if !self.credentials.has_password()
                    && allowed.registry.choose(&offered).is_some() =>
            {
                RfbError::CredentialsRequired
            }
            RfbError::NoCommonSecurityType { offered, .. } => {
                let left_out = offered
                    .iter()
                    .map(|&id| LeftOut {
                        id,
                        because: Self::left_out_because(id, &allowed.registry),
                    })
                    .collect();
                RfbError::NoCommonSecurityType { offered, left_out }
            }
            other => other,
        }
    }

    /// Why the offered type `id` is not one the negotiation could choose from `allowed`: the
    /// session's security type leaves it out, the session lacks its credentials, or it is
    /// unknown.
    fn left_out_because(id: u8, allowed: &SecurityRegistry) -> LeftOutBecause {
        if !allowed.contains(id) {
            return match security_type_name(id) {
                Some(_) => LeftOutBecause::NotSelected,
                None => LeftOutBecause::Unsupported,
            };
        }
        match id {
            ARD_ID | MS_LOGON_II_ID => LeftOutBecause::NoLogin,
            _ => LeftOutBecause::NoPassword,
        }
    }

    /// Asks before the password goes out over `chosen` when the guard is on and `chosen` does
    /// not check the server's identity. Types that send no password are not asked about; Tight
    /// asks once its inner authentication turns out to be VNC authentication.
    async fn password_gate(&self, chosen: u8) -> Result<(), RfbError> {
        match chosen {
            VNC_AUTH_ID | ARD_ID | MS_LOGON_II_ID => self.gate().pass(chosen).await,
            _ => Ok(()),
        }
    }

    fn gate(&self) -> PasswordGate<'_> {
        PasswordGate {
            ask: self.guard_unverified.then_some(&self.trust),
            host: &self.host,
            port: self.port,
        }
    }

    /// Runs the handshake over `stream` up to and including `SecurityResult`.
    pub async fn negotiate<S>(&self, mut stream: S) -> Result<Negotiated<S>, RfbError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send,
    {
        let mut handshake = Handshake::new();
        let mut greeting = [0u8; 12];
        stream.read_exact(&mut greeting).await?;
        let version = handshake.negotiate_version(&greeting)?;
        stream.write_all(version.client_bytes()).await?;
        stream.flush().await?;

        let offer = read_security_offer(&mut stream, version).await?;
        let allowed = self.allowed();
        let chosen = handshake
            .choose_security_type(offer, &self.usable_registry(&allowed.registry))
            .map_err(|error| self.explain_no_choice(error, &allowed))?;
        self.password_gate(chosen).await?;
        if version.client_chooses_security_type() {
            stream.write_all(&[chosen]).await?;
            stream.flush().await?;
        }

        let credentials = &self.credentials;
        let mut identity = None;
        let (mut secure, security) = match chosen {
            NONE_ID => (SecureStream::Plain(stream), NegotiatedSecurity::None),
            VNC_AUTH_ID => {
                let password = credentials.password().unwrap_or_default();
                super::perform_vnc_auth(&mut stream, password).await?;
                stream.flush().await?;
                (SecureStream::Plain(stream), NegotiatedSecurity::VncAuth)
            }
            TIGHT_ID => {
                let auth = tight::negotiate(&mut stream, credentials, &self.gate()).await?;
                (SecureStream::Plain(stream), NegotiatedSecurity::Tight(auth))
            }
            VENCRYPT_ID => {
                let (secure, subtype, accepted) = vencrypt::negotiate(
                    stream,
                    credentials,
                    &self.trust,
                    &self.host,
                    self.port,
                    // A pinned server's downgrade to cleartext Plain is refused like any other.
                    self.allow_plaintext_credentials && !allowed.pinned,
                )
                .await?;
                identity = accepted;
                (secure, NegotiatedSecurity::VeNCrypt(subtype))
            }
            ARD_ID => {
                ard::negotiate(&mut stream, credentials).await?;
                (SecureStream::Plain(stream), NegotiatedSecurity::Ard)
            }
            MS_LOGON_II_ID => {
                ms_logon_ii::negotiate(&mut stream, credentials).await?;
                (SecureStream::Plain(stream), NegotiatedSecurity::MsLogonIi)
            }
            other => {
                let variant = Ra2Variant::from_id(other).ok_or_else(|| {
                    RfbError::SecurityHandshakeFailed(format!(
                        "security type {other} is registered but has no handshake implementation"
                    ))
                })?;
                let (secure, accepted) = ra2::negotiate(
                    stream,
                    variant,
                    credentials,
                    &self.trust,
                    &self.host,
                    self.port,
                    self.ra2_client_key.clone(),
                )
                .await?;
                identity = Some(accepted);
                (secure, NegotiatedSecurity::Ra2(variant))
            }
        };

        if expects_security_result(version, chosen) {
            read_security_result(&mut secure, version).await?;
        }
        let (version, security_type) = handshake.complete()?;
        let session = SessionState {
            version,
            security_type,
            weak_auth: security.classification().is_weak(),
        };
        Ok(Negotiated {
            stream: secure,
            handshake,
            registry: self.registry.clone(),
            session,
            security,
            identity,
        })
    }
}

/// The types one negotiation may choose from.
struct Allowed {
    registry: SecurityRegistry,
    /// The downgrade guard is on and the server's identity is pinned: only types that check
    /// it are in `registry`.
    pinned: bool,
}

/// Holds the password back from a server that has not proven its identity until the user
/// agrees ([`SecurityNegotiator::guard_unverified_servers`]).
pub(crate) struct PasswordGate<'a> {
    /// Who is asked; `None` lets the password through without asking.
    ask: Option<&'a ServerTrust>,
    host: &'a str,
    port: u16,
}

impl PasswordGate<'static> {
    /// A gate that never asks.
    #[cfg(test)]
    pub(crate) const OPEN: Self = Self {
        ask: None,
        host: "",
        port: 0,
    };
}

impl PasswordGate<'_> {
    /// Lets the password go out over `security_type`: at once without the guard, else once the
    /// prompter agrees.
    pub(crate) async fn pass(&self, security_type: u8) -> Result<(), RfbError> {
        let Some(trust) = self.ask else {
            return Ok(());
        };
        trust
            .consent(UnverifiedLogin {
                host: self.host.to_owned(),
                port: self.port,
                security_type,
            })
            .await
    }
}

/// A completed security handshake.
pub struct Negotiated<S> {
    stream: SecureStream<S>,
    handshake: Handshake,
    registry: SecurityRegistry,
    session: SessionState,
    security: NegotiatedSecurity,
    identity: Option<ServerIdentity>,
}

impl<S> std::fmt::Debug for Negotiated<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Negotiated")
            .field("stream", &self.stream)
            .field("session", &self.session)
            .field("security", &self.security)
            .finish_non_exhaustive()
    }
}

impl<S> Negotiated<S> {
    /// Version, type id and the persistent weak-auth flag (set for every unencrypted or
    /// legacy-crypto negotiation).
    pub fn session(&self) -> SessionState {
        self.session
    }

    /// Exactly what was negotiated, down to the VeNCrypt subtype / Tight auth / RA2 variant.
    pub fn security(&self) -> NegotiatedSecurity {
        self.security
    }

    /// The server identity trust accepted; `None` for security types that present none.
    pub fn identity(&self) -> Option<&ServerIdentity> {
        self.identity.as_ref()
    }

    /// The classification the persistent warning reads.
    pub fn classification(&self) -> Classification {
        self.security.classification()
    }

    pub fn stream(&self) -> &SecureStream<S> {
        &self.stream
    }
}

impl<S> Negotiated<S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    /// An [`RfbClient`] ready for [`RfbClient::init`] over the negotiated stream.
    pub fn into_client(self) -> RfbClient<SecureStream<S>> {
        let tight = matches!(self.security, NegotiatedSecurity::Tight(_));
        RfbClient::from_negotiated(self.stream, self.handshake, self.registry, tight)
    }
}
