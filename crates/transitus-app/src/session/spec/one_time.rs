//! A one-time connect: a saved session (or a quick connect) opened with a protocol or a
//! credential chosen for this connect only ([`ConnectOverride`]), without changing anything
//! stored.
//!
//! # What is connected
//!
//! - The session's own protocol, or another of the SSH family (SSH, SFTP, SCP): the saved
//!   session as stored, or its clone with every unit at its effective value and the protocol
//!   swapped, so its profiles, jump hosts, forwards and terminal settings stay.
//! - Any other protocol (RDP, VNC, FTP, Telnet): a quick connect to the session's host as its
//!   user name, on the protocol's standard port over its default profile.
//! - Serial and the local shell are never targets.
//!
//! # What is kept
//!
//! Nothing is written: the saved session file stays as it was, and the connect goes in no
//! session history, no remembered user name and no key file history. The tab holds the
//! [`OneTimeLogin`] for its life, so a reconnect signs in the same way with the same target; the
//! typed secret lives only in `Zeroizing` strings and `Debug` never prints it. A one-time
//! connect's tab is never saved with the layout (`Tab::is_transient`), nor is its output logged;
//! Save as new session turns it into a saved session without the typed secret.
//!
//! A quick connect given a credential before it connects ([`OneTimeOrigin::Quick`]) is a quick
//! tab like any other: the layout keeps it, and a restore brings it back without the credential.

use std::path::Path;

use transitus_core::model::{
    CredentialChoice, CredentialRef, ProfileProtocol, ProtocolConfig, Session, SessionId,
};
use transitus_core::profiles::ProtocolProfileSet;
use zeroize::Zeroizing;

use super::{SavedSession, SpecError};
use crate::panels::session_tree::{QuickConnect, QuickProtocol};
use crate::session::prompt::EnteredCredential;

/// What one connect uses instead of the session's protocol or credential. `Debug` names no
/// secret.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ConnectOverride {
    /// The protocol to connect with; `None` keeps the session's.
    pub protocol: Option<ProfileProtocol>,
    /// The credential to sign in with; `None` signs in as the session does.
    pub credential: Option<EnteredCredential>,
}

/// What a one-time connect starts from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OneTimeOrigin {
    Saved(SessionId),
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "a quick connect signs in through the prompts of its session, not a one-time connect"
        )
    )]
    Quick(QuickConnect),
}

/// A connect with a [`ConnectOverride`] (see the module docs).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OneTimeConnect {
    pub origin: OneTimeOrigin,
    pub with: ConnectOverride,
}

/// What a one-time connect opens, before a protocol integration resolves it.
#[derive(Clone, Debug, PartialEq)]
pub enum PlanTarget {
    /// The saved session, or its resolved clone with another protocol of the SSH family; never
    /// stored.
    Session(Box<Session>),
    /// A quick connect. `scp` makes its SSH target an SCP file session, which no quick
    /// protocol names.
    Quick { request: QuickConnect, scp: bool },
}

/// A one-time connect resolved to what it opens and what its tab keeps.
#[derive(Clone, Debug, PartialEq)]
pub struct OneTimePlan {
    pub target: PlanTarget,
    pub login: OneTimeLogin,
}

/// What the tab of a one-time connect keeps for its life (see the module docs). `Debug` names
/// no secret.
#[derive(Clone, Debug, PartialEq)]
pub struct OneTimeLogin {
    /// The credential chosen for this connect; `None` signs in as the session does.
    pub credential: Option<EnteredCredential>,
    /// The tab is never saved with the layout.
    pub transient: bool,
    /// The session Save as new session starts from; `None` leaves it to the tab's key.
    pub unsaved: Option<Box<Session>>,
    /// The saved session the connect started from, which the tab's key does not name when it
    /// opened as another protocol family; `None` for a quick connect.
    pub source: Option<SessionId>,
}

/// Whether `protocol` belongs to the SSH family, whose sessions share one configuration.
fn ssh_family(protocol: ProfileProtocol) -> bool {
    matches!(
        protocol,
        ProfileProtocol::Ssh | ProfileProtocol::Sftp | ProfileProtocol::Scp
    )
}

/// The quick connect protocol `protocol` opens as, and whether it is SCP; `None` for a protocol
/// that is never a target.
fn quick_protocol(protocol: ProfileProtocol) -> Option<(QuickProtocol, bool)> {
    Some(match protocol {
        ProfileProtocol::Ssh => (QuickProtocol::Ssh, false),
        ProfileProtocol::Sftp => (QuickProtocol::Sftp, false),
        ProfileProtocol::Scp => (QuickProtocol::Sftp, true),
        ProfileProtocol::Telnet => (QuickProtocol::Telnet, false),
        ProfileProtocol::Rdp => (QuickProtocol::Rdp, false),
        ProfileProtocol::Vnc => (QuickProtocol::Vnc, false),
        ProfileProtocol::Ftp => (QuickProtocol::Ftp, false),
        ProfileProtocol::Serial | ProfileProtocol::LocalShell => return None,
    })
}

/// The user name a resolved session stores, where its protocol has one.
fn stored_username(protocol: &ProtocolConfig) -> Option<String> {
    match protocol {
        ProtocolConfig::Ssh(ssh) | ProtocolConfig::Sftp(ssh) | ProtocolConfig::Scp(ssh) => {
            ssh.login_name().map(str::to_owned)
        }
        ProtocolConfig::Ftp(ftp) => ftp.username.clone().filter(|name| !name.trim().is_empty()),
        _ => None,
    }
}

impl ConnectOverride {
    /// Whether one connect may use `protocol`: Serial and the local shell never.
    pub fn is_target(protocol: ProfileProtocol) -> bool {
        quick_protocol(protocol).is_some()
    }

    /// The vault credential chosen, when it is one.
    pub fn saved_credential(&self) -> Option<CredentialRef> {
        match self.credential {
            Some(EnteredCredential::Saved(id)) => Some(id),
            _ => None,
        }
    }
}

/// What a one-time connect dialog shows of the saved session it starts from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OneTimeSubject {
    pub name: String,
    pub host: String,
    pub protocol: ProfileProtocol,
    /// The saved user name; empty when the session has none.
    pub username: String,
    port: u16,
}

impl OneTimeSubject {
    /// Reads session `id` from the store under `dir`, its units resolved over `profiles`;
    /// a session with no host (serial, local shell) is not a subject.
    pub fn read(
        dir: Option<&Path>,
        id: SessionId,
        profiles: &ProtocolProfileSet,
    ) -> Result<Self, SpecError> {
        let saved = SavedSession::read(dir.ok_or(SpecError::NotFound)?, id)?.session;
        let protocol = ProfileProtocol::of(&saved.protocol);
        let resolved = profiles.materialise(&saved);
        let (host, port) = resolved
            .protocol
            .endpoint()
            .ok_or(SpecError::Unsupported(protocol.label()))?;
        Ok(Self {
            name: saved.name,
            host: host.to_owned(),
            protocol,
            username: stored_username(&resolved.protocol).unwrap_or_default(),
            port,
        })
    }

    /// The port a connect with `to` dials: the session's own within its protocol family, else
    /// the standard port of `to`.
    pub fn port_for(&self, to: ProfileProtocol) -> u16 {
        if to == self.protocol || (ssh_family(self.protocol) && ssh_family(to)) {
            return self.port;
        }
        quick_protocol(to).map_or(self.port, |(quick, _)| quick.default_port())
    }
}

impl OneTimeConnect {
    /// What this connect opens, the saved session read from the store under `dir` and resolved
    /// over `profiles` (see the module docs).
    pub fn plan(
        &self,
        dir: Option<&Path>,
        profiles: &ProtocolProfileSet,
    ) -> Result<OneTimePlan, SpecError> {
        let (target, unsaved) = match &self.origin {
            OneTimeOrigin::Saved(id) => {
                let saved = SavedSession::read(dir.ok_or(SpecError::NotFound)?, *id)?.session;
                self.saved_plan(saved, profiles)?
            }
            OneTimeOrigin::Quick(request) => (self.quick_plan(request)?, None),
        };
        Ok(OneTimePlan {
            target,
            login: OneTimeLogin {
                credential: self.with.credential.clone(),
                transient: matches!(self.origin, OneTimeOrigin::Saved(_)),
                unsaved: unsaved.map(Box::new),
                source: match self.origin {
                    OneTimeOrigin::Saved(id) => Some(id),
                    OneTimeOrigin::Quick(_) => None,
                },
            },
        })
    }

    fn saved_plan(
        &self,
        saved: Session,
        profiles: &ProtocolProfileSet,
    ) -> Result<(PlanTarget, Option<Session>), SpecError> {
        // Before the units are copied to another protocol, which forgets the profile.
        let block = if self.with.credential.is_some() {
            profiles.newer_version_block(&saved)
        } else {
            profiles.connect_block(&saved)
        };
        if let Some(reason) = block {
            return Err(SpecError::Chain(reason.to_owned()));
        }
        let own = ProfileProtocol::of(&saved.protocol);
        let to = self.with.protocol.unwrap_or(own);
        let (quick, scp) = quick_protocol(to).ok_or(SpecError::Unsupported(to.label()))?;
        let session = if to == own {
            saved
        } else if ssh_family(own) && ssh_family(to) {
            let mut resolved = profiles.materialise(&saved);
            resolved.protocol = match resolved.protocol {
                ProtocolConfig::Ssh(ssh) | ProtocolConfig::Sftp(ssh) | ProtocolConfig::Scp(ssh) => {
                    match to {
                        ProfileProtocol::Sftp => ProtocolConfig::Sftp(ssh),
                        ProfileProtocol::Scp => ProtocolConfig::Scp(ssh),
                        _ => ProtocolConfig::Ssh(ssh),
                    }
                }
                other => other,
            };
            // Every unit is the session's now; a profile of the old protocol names nothing.
            resolved.protocol_profile = None;
            resolved
        } else {
            let resolved = profiles.materialise(&saved);
            let host = resolved
                .protocol
                .endpoint()
                .map(|(host, _)| host.to_owned())
                .ok_or(SpecError::Unsupported(own.label()))?;
            let request = QuickConnect {
                protocol: quick,
                username: stored_username(&resolved.protocol),
                host,
                port: quick.default_port(),
                port_typed: false,
            };
            let unsaved = self.unsaved(request.to_saved_session(), scp);
            return Ok((PlanTarget::Quick { request, scp }, unsaved));
        };
        let unsaved = Session {
            id: SessionId::random(),
            ..session.clone()
        };
        let unsaved = self.unsaved(Some(unsaved), false);
        Ok((PlanTarget::Session(Box::new(session)), unsaved))
    }

    fn quick_plan(&self, request: &QuickConnect) -> Result<PlanTarget, SpecError> {
        let Some(to) = self.with.protocol else {
            return Ok(PlanTarget::Quick {
                request: request.clone(),
                scp: false,
            });
        };
        let (protocol, scp) = quick_protocol(to).ok_or(SpecError::Unsupported(to.label()))?;
        let request = if protocol == request.protocol {
            request.clone()
        } else {
            QuickConnect {
                protocol,
                port: protocol.default_port(),
                port_typed: false,
                ..request.clone()
            }
        };
        Ok(PlanTarget::Quick { request, scp })
    }

    /// `session` as Save as new session prefills it: as SCP when `scp`, signing in with the
    /// chosen vault credential, or with none after a typed one.
    fn unsaved(&self, session: Option<Session>, scp: bool) -> Option<Session> {
        let mut session = session?;
        if scp
            && let ProtocolConfig::Sftp(ssh) | ProtocolConfig::Ssh(ssh) = session.protocol.clone()
        {
            session.protocol = ProtocolConfig::Scp(ssh);
        }
        if let (Some(credential), Some(slot)) =
            (&self.with.credential, session.protocol.credential_mut())
        {
            *slot = Some(match credential {
                EnteredCredential::Saved(id) => CredentialChoice::Use(*id),
                EnteredCredential::Password { .. } | EnteredCredential::KeyFile { .. } => {
                    CredentialChoice::None
                }
            });
        }
        Some(session)
    }
}

/// `session` for a connect that brings its own login. Where only the login its tags may give stops
/// the connect ([`ProtocolProfileSet::connect_block`]), it sets none, since that one is not used.
pub fn with_chosen_login(mut session: Session, profiles: &ProtocolProfileSet) -> Session {
    if profiles.connect_block(&session).is_some()
        && let Some(slot @ None) = session.protocol.credential_mut()
    {
        *slot = Some(CredentialChoice::None);
    }
    session
}

impl OneTimePlan {
    /// The protocol this connect opens.
    pub fn protocol(&self) -> ProfileProtocol {
        match &self.target {
            PlanTarget::Session(session) => ProfileProtocol::of(&session.protocol),
            PlanTarget::Quick { scp: true, .. } => ProfileProtocol::Scp,
            PlanTarget::Quick { request, .. } => match request.protocol {
                QuickProtocol::Ssh => ProfileProtocol::Ssh,
                QuickProtocol::Sftp => ProfileProtocol::Sftp,
                QuickProtocol::Telnet => ProfileProtocol::Telnet,
                QuickProtocol::Rdp => ProfileProtocol::Rdp,
                QuickProtocol::Vnc => ProfileProtocol::Vnc,
                QuickProtocol::Ftp => ProfileProtocol::Ftp,
                QuickProtocol::LocalShell => ProfileProtocol::LocalShell,
            },
        }
    }

    /// The saved session the plan connects (a clone keeps its id, so its jump hosts resolve);
    /// `None` for a quick connect.
    pub fn saved_id(&self) -> Option<SessionId> {
        match &self.target {
            PlanTarget::Session(session) => Some(session.id),
            PlanTarget::Quick { .. } => None,
        }
    }
}

impl OneTimeLogin {
    /// The vault credential chosen, when it is one.
    pub fn saved_credential(&self) -> Option<CredentialRef> {
        match self.credential {
            Some(EnteredCredential::Saved(id)) => Some(id),
            _ => None,
        }
    }

    /// The user name typed with the credential, when one was.
    pub fn typed_username(&self) -> Option<&str> {
        match &self.credential {
            Some(
                EnteredCredential::Password { username, .. }
                | EnteredCredential::KeyFile { username, .. },
            ) => Some(username.trim()).filter(|name| !name.is_empty()),
            _ => None,
        }
    }

    /// The password typed for this connect.
    pub fn typed_password(&self) -> Option<&Zeroizing<String>> {
        match &self.credential {
            Some(EnteredCredential::Password { password, .. }) => Some(password),
            _ => None,
        }
    }

    /// Whether the credential was typed (a password or a key file), not chosen from the vault.
    pub fn is_typed(&self) -> bool {
        matches!(
            self.credential,
            Some(EnteredCredential::Password { .. } | EnteredCredential::KeyFile { .. })
        )
    }

    /// The session Save as new session prefills, without any typed secret.
    pub fn to_saved_session(&self) -> Option<Session> {
        self.unsaved.as_deref().cloned()
    }
}

/// One-time connects waiting for an unlock dialog, under the numbers their deferrals carry; in
/// memory only.
#[derive(Debug, Default)]
pub struct OneTimeQueue {
    next: u64,
    waiting: Vec<(u64, OneTimeConnect)>,
}

impl OneTimeQueue {
    /// Holds `request` and gives the number it waits under.
    pub fn hold(&mut self, request: OneTimeConnect) -> u64 {
        self.next += 1;
        self.waiting.push((self.next, request));
        self.next
    }

    /// The request held under `number`.
    pub fn get(&self, number: u64) -> Option<&OneTimeConnect> {
        self.waiting
            .iter()
            .find_map(|(held, request)| (*held == number).then_some(request))
    }

    /// Takes the request held under `number` back.
    pub fn take(&mut self, number: u64) -> Option<OneTimeConnect> {
        let at = self.waiting.iter().position(|(held, _)| *held == number)?;
        Some(self.waiting.remove(at).1)
    }
}

#[cfg(test)]
mod tests;
