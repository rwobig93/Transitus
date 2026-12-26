//! Which vault entries a write makes sessions and protocol profiles newly use, and where each
//! would be sent, so a caller that may not assign a credential can be refused before anything is
//! saved.
//!
//! A use is an entry together with its [`Destination`]: the server a login signs in to, or the
//! proxy or RD Gateway on the way. The login of a profile has none, since any session may use it.
//! [`Protection`] says whether the far end proves itself before the login is sent. Where it does
//! not, the hop the connection passes can read the login, so that hop is part of the destination.
//!
//! What a session only inherits from its protocol's default profile is left out of a session
//! change: the user chose that login for every server of the protocol, and the connection
//! withholds it from a server that does not prove its identity. A gateway or hop the session
//! itself sets is not part of that choice, and neither is a change of the default, so both are
//! reported.

use std::collections::HashMap;
use std::fmt;

use super::chain::{ConnectChange, SessionSnapshot};
use super::resolve::{Effective, ProfileLayer, ProtocolProfileSet};
use super::tag_match::TaggedCredential;
use crate::model::{
    CredentialRef, GatewayCredential, PortForwardSpec, ProfileProtocol, ProtocolProfileId,
    ProxyChoice, ProxyRef, RdpGateway, Session, SessionId, Source,
};

/// A write about to be made.
#[derive(Clone, Debug)]
pub enum ReachChange<'a> {
    /// A session, a profile or a default saved.
    Connect(ConnectChange<'a>),
    /// A protocol profile deleted, with the sessions that name it pointed at `reassign` (`None`:
    /// the protocol default). A default that names the profile is cleared.
    ProfileRemoved {
        profile: ProtocolProfileId,
        reassign: Option<ProtocolProfileId>,
    },
    /// The tags of a vault entry replaced by the ones given.
    EntryTags(&'a TaggedCredential),
}

/// What holds a credential.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CredentialHolder {
    Session(SessionId),
    Profile(ProtocolProfileId),
}

/// What a login signs in to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Service {
    /// The session's server.
    Server(ProfileProtocol),
    /// The session connected through.
    JumpHost,
    HttpProxy,
    SocksProxy,
    RdpGateway,
}

/// Where a login is sent.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Destination {
    pub service: Service,
    /// Trimmed and in lower case.
    pub host: String,
    pub port: u16,
    /// The hop that can read an [`Unchecked`](Protection::Unchecked) login on its way.
    pub hop: Option<Box<Destination>>,
}

impl Destination {
    fn new(service: Service, host: &str, port: u16) -> Self {
        Self {
            service,
            host: host.trim().to_lowercase(),
            port,
            hop: None,
        }
    }

    fn same_address(&self, other: &Self) -> bool {
        (self.service, &self.host, self.port) == (other.service, &other.host, other.port)
    }
}

/// `host:port`, with an IPv6 address in brackets.
impl fmt::Display for Destination {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.host.contains(':') {
            write!(f, "[{}]:{}", self.host, self.port)
        } else {
            write!(f, "{}:{}", self.host, self.port)
        }
    }
}

/// Whether the far end proves its identity before a login is sent to it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Protection {
    Checked,
    Unchecked,
}

impl Protection {
    /// The protection of the server login of `effective`.
    fn of(effective: &Effective<'_>) -> Self {
        let checked = match effective.protocol {
            ProfileProtocol::Ssh
            | ProfileProtocol::Sftp
            | ProfileProtocol::Scp
            | ProfileProtocol::Rdp => true,
            // A stored login is never sent over these: the sign-in happens in the terminal.
            ProfileProtocol::Telnet | ProfileProtocol::Serial | ProfileProtocol::LocalShell => true,
            ProfileProtocol::Ftp => effective
                .ftp
                .as_ref()
                .is_some_and(|ftp| ftp.settings.security.is_tls()),
            ProfileProtocol::Vnc => effective.vnc.as_ref().is_some_and(|vnc| {
                let settings = &vnc.settings;
                settings
                    .security
                    .authenticates_server(settings.allow_plaintext_credentials)
            }),
        };
        if checked {
            Self::Checked
        } else {
            Self::Unchecked
        }
    }
}

/// One vault entry a session or profile uses.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CredentialUse {
    /// `None` for a gateway or hop that carries whatever login is set later.
    pub credential: Option<CredentialRef>,
    pub holder: CredentialHolder,
    /// `None` for the login of a profile, which has no host, and for the login a SOCKS forward
    /// asks of its clients.
    pub destination: Option<Destination>,
    pub protection: Protection,
}

impl CredentialUse {
    /// Whether a holder that has this use gains nothing by `next`: the same entry at the same
    /// place, no less protected than before.
    fn covers(&self, next: &Self) -> bool {
        if self.holder != next.holder
            || (next.credential.is_some() && next.credential != self.credential)
        {
            return false;
        }
        let checked = next.protection == Protection::Checked;
        let same_place = match (&self.destination, &next.destination) {
            (None, None) => true,
            (Some(old), Some(new)) => old.same_address(new) && (checked || old.hop == new.hop),
            _ => false,
        };
        same_place && (checked || self.protection == Protection::Unchecked)
    }
}

/// What a write newly uses.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Added {
    /// The changed session or profile first.
    pub uses: Vec<CredentialUse>,
    /// The write may also give a session a login by its tags, which the vault has not named yet.
    pub unknown_tags: bool,
}

impl Added {
    pub fn is_empty(&self) -> bool {
        self.uses.is_empty() && !self.unknown_tags
    }
}

/// A use with what decides whether a session merely inherits it.
struct Found {
    used: CredentialUse,
    /// The entry comes from the protocol's default profile.
    inherited: bool,
    /// The session itself sets the gateway or hop that carries the login.
    own_carrier: bool,
}

/// The uses before and after a write.
pub struct CredentialReach;

impl CredentialReach {
    /// The uses `change` adds to the ones `sessions` and `profiles` already have; a removed use is
    /// never reported. `profiles` must know the vault's tags as well as they can be known.
    pub fn added(
        change: &ReachChange<'_>,
        sessions: &SessionSnapshot,
        profiles: &ProtocolProfileSet,
    ) -> Added {
        let before = State {
            sessions: sessions.sessions().clone(),
            profiles: profiles.clone(),
        };
        let after = before.with(change);
        let changed = match change {
            ReachChange::Connect(ConnectChange::Session(session)) => Some(session.id),
            ReachChange::Connect(ConnectChange::SessionProfile { session, .. }) => Some(*session),
            _ => None,
        };

        let mut added = Added {
            uses: Self::added_to_profiles(change, &before, &after),
            unknown_tags: matches!(change, ReachChange::EntryTags(_))
                && !profiles.tag_credentials().is_known(),
        };
        let mut ids: Vec<SessionId> = after.sessions.keys().copied().collect();
        ids.sort_by_key(|id| (changed != Some(*id), id.0));
        for id in ids {
            let next = &after.sessions[&id];
            let previous = before.sessions.get(&id);
            let old = previous.map_or_else(Vec::new, |previous| before.uses_of(previous));
            for found in after.uses_of(next) {
                let known = old.iter().any(|old| old.used.covers(&found.used));
                let left_out = changed.is_some()
                    && found.inherited
                    && !(changed == Some(id) && newly_carried(&found, &old));
                if !known && !left_out && !added.uses.contains(&found.used) {
                    added.uses.push(found.used);
                }
            }
            added.unknown_tags |= after.profiles.waits_for_tag_credentials(next)
                && previous.is_none_or(|previous| {
                    (changed == Some(id) && picks_differently(previous, next))
                        || moves_the_login(&before, previous, &after, next)
                });
        }
        added
    }

    /// The uses the changed profile itself gains. A profile made the default reports every entry
    /// it holds, since each new session of its protocol uses them from then on.
    fn added_to_profiles(
        change: &ReachChange<'_>,
        before: &State,
        after: &State,
    ) -> Vec<CredentialUse> {
        match change {
            ReachChange::Connect(ConnectChange::Profile(profile)) => {
                let old = before
                    .profiles
                    .profile(profile.id())
                    .map_or_else(Vec::new, |old| before.uses_of_profile(old));
                after
                    .uses_of_profile(profile)
                    .into_iter()
                    .filter(|next| !old.iter().any(|old| old.covers(next)))
                    .collect()
            }
            ReachChange::Connect(ConnectChange::Default {
                protocol,
                profile: Some(id),
            }) if before.profiles.default_id(*protocol) != Some(*id) => after
                .profiles
                .profile(*id)
                .map_or_else(Vec::new, |profile| after.uses_of_profile(profile))
                .into_iter()
                .filter(|used| used.credential.is_some())
                .collect(),
            _ => Vec::new(),
        }
    }
}

/// Whether the session's own gateway or hop carries a login it did not carry in `old`.
fn newly_carried(found: &Found, old: &[Found]) -> bool {
    let hop = |used: &CredentialUse| used.destination.as_ref().and_then(|to| to.hop.clone());
    found.own_carrier
        && match hop(&found.used) {
            // The use is the gateway's own, which the caller has found to be new.
            None => true,
            Some(route) => !old.iter().any(|old| {
                old.used.credential == found.used.credential
                    && hop(&old.used).as_ref() == Some(&route)
            }),
        }
}

/// Whether another entry may sign in to `next` than to `previous`, going by the session itself.
fn picks_differently(previous: &Session, next: &Session) -> bool {
    let login = |session: &Session| session.protocol.login_overrides().credential;
    previous.tags != next.tags
        || previous.protocol_profile != next.protocol_profile
        || login(previous) != login(next)
}

/// Whether a login the vault has not named yet would go anywhere it did not go before.
fn moves_the_login(before: &State, previous: &Session, after: &State, next: &Session) -> bool {
    let old = before.login_uses(None, CredentialHolder::Session(next.id), previous);
    after
        .login_uses(None, CredentialHolder::Session(next.id), next)
        .iter()
        .any(|next| !old.iter().any(|old| old.covers(next)))
}

/// The sessions and profiles on one side of a write.
struct State {
    sessions: HashMap<SessionId, Session>,
    profiles: ProtocolProfileSet,
}

impl State {
    /// This state with `change` applied.
    fn with(&self, change: &ReachChange<'_>) -> Self {
        let mut sessions = self.sessions.clone();
        let mut profiles = self.profiles.clone();
        match change {
            ReachChange::Connect(ConnectChange::Session(session)) => {
                sessions.insert(session.id, (*session).clone());
            }
            ReachChange::Connect(ConnectChange::SessionProfile { session, profile }) => {
                if let Some(session) = sessions.get_mut(session) {
                    session.protocol_profile = *profile;
                }
            }
            ReachChange::Connect(ConnectChange::Profile(profile)) => {
                profiles.insert((*profile).clone());
            }
            ReachChange::Connect(ConnectChange::Default { protocol, profile }) => {
                profiles.set_default(*protocol, *profile);
            }
            ReachChange::ProfileRemoved { profile, reassign } => {
                profiles.remove(*profile);
                for session in sessions.values_mut() {
                    if session.protocol_profile == Some(*profile) {
                        session.protocol_profile = *reassign;
                    }
                }
            }
            ReachChange::EntryTags(entry) => {
                let tags = profiles.tag_credentials().with_entry(entry);
                profiles = profiles.with_tag_credentials(tags);
            }
        }
        Self { sessions, profiles }
    }

    /// Every use of `session`.
    fn uses_of(&self, session: &Session) -> Vec<Found> {
        let holder = CredentialHolder::Session(session.id);
        let effective = self.profiles.resolve(session);
        // A session that names or is tagged with the current default inherits it all the same.
        let default = self.profiles.default_id(effective.protocol);
        let inherited = |source: Source| {
            source == Source::DefaultProfile
                || (matches!(source, Source::Profile | Source::TagProfile)
                    && default.is_some()
                    && effective.parent.id() == default)
        };
        let mut found = Vec::new();
        let login = effective.login.settings.credential.id();
        if login.is_some() {
            let inherited = inherited(effective.login.sources.credential);
            found.extend(
                self.login_uses_in(login, holder, &effective)
                    .into_iter()
                    .map(|(used, carrier)| Found {
                        used,
                        inherited,
                        own_carrier: carrier == Some(Source::Session),
                    }),
            );
        }
        found.extend(
            self.own_logins(holder, &effective)
                .into_iter()
                .map(|(used, source)| Found {
                    used,
                    inherited: inherited(source),
                    own_carrier: false,
                }),
        );
        found
    }

    /// Every use of `profile` itself, whatever sessions use it. A gateway or hop that would carry
    /// a login the profile does not set is a use without an entry.
    fn uses_of_profile(&self, profile: &ProfileLayer) -> Vec<CredentialUse> {
        let holder = CredentialHolder::Profile(profile.id());
        let effective = self.profiles.resolve_profile(profile);
        let login = effective.login.settings.credential.id();
        let protection = Protection::of(&effective);
        let mut uses = Vec::new();
        if login.is_some() {
            uses.push(CredentialUse {
                credential: login,
                holder,
                destination: None,
                protection,
            });
        }
        if protection == Protection::Unchecked
            && let Some((hop, _)) = self.hop(&effective)
        {
            uses.push(CredentialUse {
                credential: login,
                holder,
                destination: Some(hop),
                protection,
            });
        }
        uses.extend(gateway_login_use(login, holder, &effective).map(|(used, _)| used));
        uses.extend(
            self.own_logins(holder, &effective)
                .into_iter()
                .map(|(used, _)| used),
        );
        uses
    }

    /// Where the login of `session` goes, as uses of `credential`.
    fn login_uses(
        &self,
        credential: Option<CredentialRef>,
        holder: CredentialHolder,
        session: &Session,
    ) -> Vec<CredentialUse> {
        self.login_uses_in(credential, holder, &self.profiles.resolve(session))
            .into_iter()
            .map(|(used, _)| used)
            .collect()
    }

    /// The server, and the RD Gateway that signs in with the session's login, as uses of
    /// `credential`; each with the layer that set the gateway or hop that carries it, if one does.
    fn login_uses_in(
        &self,
        credential: Option<CredentialRef>,
        holder: CredentialHolder,
        effective: &Effective<'_>,
    ) -> Vec<(CredentialUse, Option<Source>)> {
        let protection = Protection::of(effective);
        let hop = (protection == Protection::Unchecked)
            .then(|| self.hop(effective))
            .flatten();
        let carrier = hop.as_ref().map(|(_, source)| *source);
        let destination = effective.host.map(|host| Destination {
            hop: hop.map(|(hop, _)| Box::new(hop)),
            ..Destination::new(
                Service::Server(effective.protocol),
                host,
                effective.port().unwrap_or_default(),
            )
        });
        let server = CredentialUse {
            credential,
            holder,
            destination,
            protection,
        };
        let gateway = gateway_login_use(credential, holder, effective)
            .map(|(used, source)| (used, Some(source)));
        std::iter::once((server, carrier)).chain(gateway).collect()
    }

    /// The hop next to the server and the layer that set it. Hops before it are not looked at: a
    /// jump host carries them an encrypted stream.
    fn hop(&self, effective: &Effective<'_>) -> Option<(Destination, Source)> {
        let (ProxyChoice::Via(proxy), source) = effective.connect_through()? else {
            return None;
        };
        let hop = match proxy {
            ProxyRef::Http { host, port, .. } => Destination::new(Service::HttpProxy, host, *port),
            ProxyRef::Socks { host, port, .. } => {
                Destination::new(Service::SocksProxy, host, *port)
            }
            ProxyRef::Session(id) => match self.sessions.get(id) {
                Some(jump) => {
                    let jump = self.profiles.resolve(jump);
                    Destination::new(
                        Service::JumpHost,
                        jump.host.unwrap_or_default(),
                        jump.port().unwrap_or_default(),
                    )
                }
                None => Destination::new(Service::JumpHost, &id.0.to_string(), 0),
            },
        };
        Some((hop, source))
    }

    /// The entries that are not the login itself, each with the layer that set it: the proxy's,
    /// the RD Gateway's own and the ones SOCKS forwards ask their clients for.
    fn own_logins(
        &self,
        holder: CredentialHolder,
        effective: &Effective<'_>,
    ) -> Vec<(CredentialUse, Source)> {
        let mut found = Vec::new();
        let mut push = |credential, destination, protection, source| {
            let used = CredentialUse {
                credential: Some(credential),
                holder,
                destination,
                protection,
            };
            found.push((used, source));
        };
        if let Some((ProxyChoice::Via(proxy), _)) = effective.connect_through()
            && let Some(credential) = proxy.credential()
            && let Some((hop, source)) = self.hop(effective)
        {
            // Sent as it is to a proxy nothing verifies.
            push(credential, Some(hop), Protection::Unchecked, source);
        }
        if let Some(rdp) = &effective.rdp
            && let Some(gateway) = rdp.settings.gateway.via()
            && let Some(credential) = gateway.credential.id()
        {
            let destination = gateway_destination(gateway);
            push(
                credential,
                Some(destination),
                Protection::Checked,
                rdp.sources.gateway,
            );
        }
        if let Some(extras) = &effective.ssh_extras {
            let forwards = &extras.settings.forwards;
            for credential in forwards
                .iter()
                .filter_map(PortForwardSpec::socks_credential)
            {
                push(
                    credential,
                    None,
                    Protection::Checked,
                    extras.sources.forwards,
                );
            }
        }
        found
    }
}

fn gateway_destination(gateway: &RdpGateway) -> Destination {
    Destination::new(Service::RdpGateway, &gateway.host, gateway.dial_port())
}

/// The RD Gateway as a use of `credential`, when it signs in with the session's login.
fn gateway_login_use(
    credential: Option<CredentialRef>,
    holder: CredentialHolder,
    effective: &Effective<'_>,
) -> Option<(CredentialUse, Source)> {
    let rdp = effective.rdp.as_ref()?;
    let gateway = rdp.settings.gateway.via()?;
    (gateway.credential == GatewayCredential::SameAsSession).then(|| {
        let used = CredentialUse {
            credential,
            holder,
            destination: Some(gateway_destination(gateway)),
            protection: Protection::Checked,
        };
        (used, rdp.sources.gateway)
    })
}

#[cfg(test)]
mod tests;
