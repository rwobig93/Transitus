//! How RDP and VNC connects read protocol profiles: a saved session is resolved (its own units,
//! then its profile or the protocol default, then the built-in baseline) at every connect and
//! reconnect, and a quick connect takes the default profile's behaviour.

use std::path::Path;

use transitus_core::model::{
    ConnectAttemptsSettings, CredentialRef, ProfileProtocol, ProtocolConfig, RdpBarPosition,
    RdpSettings, RdpSources, RemoteDesktopUiSettings, RemoteDesktopUiSources, Session, SessionId,
    VncSettings,
};
use transitus_core::profiles::protocol::{Effective, Resolved};
use transitus_core::profiles::{PolicyBaseline, ProtocolProfileSet};
use transitus_core::settings::ProxyMode;
use transitus_core::storage::TypedStore;
use transitus_core::tab_title::TabTitle;

use crate::credential_origin::{InheritedCredentialPolicy, InheritedLogin, Transport};
use crate::session::spec::{
    OneTimeLogin, ResolvingLookup, SavedSession, SavedStop, folder_for_title, with_chosen_login,
};
use crate::session_lock::VaultSlot;
use crate::vnc::connect::SecurityChoice;

/// What a profile change reaches in an open RDP or VNC tab ([`ProfileInputs::look`]).
#[derive(Clone, Debug, PartialEq)]
pub struct RemoteLook {
    /// Whether the tab shows the remote action bar's chords.
    pub action_bar: bool,
    /// The edge of the display the action bar sits on; only RDP tabs use it.
    pub bar_position: RdpBarPosition,
    pub tab_title: TabTitle,
}

/// Reads the protocol profiles RDP and VNC connects resolve over, with the tagged credentials of
/// the vault in `vault`. Holds no profile: [`load`](Self::load) reads the profiles and the
/// vault's tags anew, so an edit applies to the next connect. The policy baseline carries only
/// the terminal logging default, which RDP and VNC do not use.
#[derive(Clone, Debug, Default)]
pub struct ProfileInputs {
    vault: VaultSlot,
    unattended: bool,
}

impl ProfileInputs {
    /// Inputs whose sessions resolve an unset credential by their tags over `vault`.
    pub fn with_vault(vault: VaultSlot) -> Self {
        Self {
            vault,
            unattended: false,
        }
    }

    /// These inputs for a connect nobody attends: a session, or a jump host of it, whose tag
    /// credential is not known yet is refused ([`VaultSlot::apply_tags_unattended`]).
    pub fn unattended(&self) -> Self {
        Self {
            unattended: true,
            ..self.clone()
        }
    }

    /// The profiles under `dir` as they are now; the built-ins alone without a data directory.
    pub fn load(&self, dir: Option<&Path>) -> ProtocolProfileSet {
        let profiles = match dir {
            Some(dir) => ProtocolProfileSet::load(dir, &PolicyBaseline::default()),
            None => ProtocolProfileSet::new(&PolicyBaseline::default()),
        };
        if self.unattended {
            self.vault.apply_tags_unattended(profiles)
        } else {
            self.vault.apply_tags(profiles)
        }
    }

    /// Whether connecting RDP or VNC `session` over `profiles` reads a stored credential, its own
    /// or a profile's. A credential a VNC connect inherits but must withhold (it cannot check the
    /// server and the profile does not allow cleartext) is never read.
    pub fn reads_credential(&self, profiles: &ProtocolProfileSet, session: &Session) -> bool {
        if profiles.waits_for_tag_credentials(session) {
            return true;
        }
        let effective = profiles.materialise(session);
        if effective.protocol.credential().is_none() {
            return false;
        }
        let ProtocolConfig::Vnc(config) = &effective.protocol else {
            return true;
        };
        let transport = Transport::Vnc {
            authenticates_server: SecurityChoice(&config.display_settings()).authenticates_server(),
        };
        let inherited = InheritedLogin::of(&profiles.resolve(session));
        !InheritedCredentialPolicy::decide(transport, inherited)
            .is_some_and(|used| used.withheld() && used.login.credential)
    }

    /// The stored credential connecting `session` over `profiles` signs in with, its own or a
    /// profile's (a tagged credential once the vault named it). Ask
    /// [`reads_credential`](Self::reads_credential) first: a withheld credential is not read.
    pub fn credential(
        &self,
        profiles: &ProtocolProfileSet,
        session: &Session,
    ) -> Option<CredentialRef> {
        profiles.materialise(session).protocol.credential()
    }

    /// `saved` resolved against the profiles under `dir` as they are now.
    pub fn resolve(&self, dir: &Path, saved: SavedSession) -> ResolvedSession {
        let profiles = self.load(Some(dir));
        let effective = profiles.resolve(&saved.session);
        let action_bar = action_bar(effective.remote_desktop.as_ref());
        let bar_position = bar_position(effective.rdp.as_ref());
        let block = profiles.connect_block(&saved.session).map(str::to_owned);
        let session = profiles.materialise(&saved.session);
        let inherited_login = InheritedLogin::of(&effective);
        let inherited_gateway = InheritedLogin::of_gateway(&effective);
        ResolvedSession {
            saved: SavedSession {
                session,
                store: saved.store,
            },
            action_bar,
            bar_position,
            inherited_login,
            inherited_gateway,
            block,
            profiles,
        }
    }

    /// What a profile change reaches in an open RDP or VNC tab of `protocol`: the saved session
    /// `saved` as the store under `dir` holds it over the profiles as they are now, a quick
    /// connect (`None`) over the protocol's default profile. `None` when the saved session is
    /// gone or no longer of `protocol`: the tab keeps what it has.
    pub fn look(
        &self,
        dir: Option<&Path>,
        saved: Option<SessionId>,
        protocol: ProfileProtocol,
    ) -> Option<RemoteLook> {
        let Some(id) = saved else {
            let defaults = QuickProfile::new(&self.load(dir), protocol, true);
            return Some(RemoteLook {
                action_bar: defaults.action_bar(),
                bar_position: defaults.rdp().action_bar_position,
                tab_title: defaults.tab_title(),
            });
        };
        let found = SavedSession::found(dir?, id)?;
        if ProfileProtocol::of(&found.session.protocol) != protocol {
            return None;
        }
        let resolved = self.resolve(dir?, found);
        Some(RemoteLook {
            action_bar: resolved.action_bar,
            bar_position: resolved.bar_position,
            tab_title: resolved.saved.session.terminal.tab_title,
        })
    }

    /// The target of saved session `id` under `dir`, resolved over the profiles as they are now
    /// with its jump hosts read from the store; `None` without a data directory, or when the
    /// session is missing, unreadable or of another protocol.
    pub fn saved_target<T: RemoteTarget>(
        &self,
        dir: Option<&Path>,
        id: SessionId,
        proxy: &ProxyMode,
        locked_proxy: bool,
    ) -> Option<Result<T, String>> {
        self.target_of(dir, id, false, proxy, locked_proxy)
    }

    /// [`saved_target`](Self::saved_target) for a one-time connect of the session that signs in
    /// as `login` says.
    pub fn one_time_target<T: RemoteTarget>(
        &self,
        dir: Option<&Path>,
        id: SessionId,
        login: &OneTimeLogin,
        proxy: &ProxyMode,
        locked_proxy: bool,
    ) -> Option<Result<T, String>> {
        self.target_of(dir, id, login.credential.is_some(), proxy, locked_proxy)
    }

    fn target_of<T: RemoteTarget>(
        &self,
        dir: Option<&Path>,
        id: SessionId,
        login_chosen: bool,
        proxy: &ProxyMode,
        locked_proxy: bool,
    ) -> Option<Result<T, String>> {
        let dir = dir?;
        let saved = match SavedSession::read(dir, id) {
            Ok(saved) if login_chosen => SavedSession {
                session: with_chosen_login(saved.session, &self.load(Some(dir))),
                ..saved
            },
            Ok(saved) => saved,
            // Not a missing session: the tab says why.
            Err(SavedStop::Newer(reason)) => return Some(Err(reason)),
            Err(_) => return None,
        };
        let resolved = self.resolve(dir, saved);
        let mut target = T::from_resolved(&resolved, proxy, locked_proxy)?;
        if let Ok(target) = &mut target {
            target.set_folder(folder_for_title(dir, &resolved.saved.session));
            target.set_action_bar(resolved.action_bar);
        }
        Some(target)
    }
}

/// What an RDP or VNC tab connects, read from a saved session ([`ProfileInputs::saved_target`]).
pub trait RemoteTarget: Sized {
    /// The target of `resolved`; `None` when it is not a session of this protocol. While the
    /// admin policy locks the proxy (`locked_proxy`) only the app-wide `proxy` applies.
    fn from_resolved(
        resolved: &ResolvedSession,
        proxy: &ProxyMode,
        locked_proxy: bool,
    ) -> Option<Result<Self, String>>;

    /// Sets the name of the saved session's folder, which the tab title may show.
    fn set_folder(&mut self, folder: Option<String>);

    /// Sets whether the tab shows the remote action bar's chords.
    fn set_action_bar(&mut self, action_bar: bool);
}

/// Whether a tab shows the remote action bar's chords: the resolved unit, else the built-in
/// value.
fn action_bar(unit: Option<&Resolved<RemoteDesktopUiSettings, RemoteDesktopUiSources>>) -> bool {
    unit.map_or_else(
        || RemoteDesktopUiSettings::builtin().action_bar,
        |unit| unit.settings.action_bar,
    )
}

/// The edge of the display the action bar sits on: the resolved unit, else the built-in value.
fn bar_position(unit: Option<&Resolved<RdpSettings, RdpSources>>) -> RdpBarPosition {
    unit.map_or_else(
        || RdpSettings::builtin().action_bar_position,
        |unit| unit.settings.action_bar_position,
    )
}

/// A saved session with every unit at its effective value, and what resolves the sessions it
/// jumps through.
pub struct ResolvedSession {
    /// The session with every unit at its effective value, and the store it was read from.
    pub saved: SavedSession,
    /// Whether the tab shows the remote action bar's chords.
    pub action_bar: bool,
    /// The edge of the display the action bar sits on (RDP).
    pub bar_position: RdpBarPosition,
    /// What of the session's login a protocol profile gave, read before the session was
    /// materialised (which makes every unit look like the session's own).
    pub inherited_login: Option<InheritedLogin>,
    /// The vault entry a protocol profile chose to sign in to the RD Gateway (RDP), read the same
    /// way.
    pub inherited_gateway: Option<InheritedLogin>,
    /// Read before the session was materialised, too.
    block: Option<String>,
    profiles: ProtocolProfileSet,
}

impl ResolvedSession {
    /// Resolves jump-host sessions through the store and the same profiles.
    pub fn lookup(&self) -> ResolvingLookup<'_, TypedStore<Session>> {
        ResolvingLookup::new(&self.saved.store, &self.profiles)
    }

    /// Why the session must not be connected ([`ProtocolProfileSet::connect_block`]).
    pub fn connect_block(&self) -> Option<&str> {
        self.block.as_deref()
    }
}

/// A login a quick connect takes from its default profile.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuickLogin {
    pub credential: Option<CredentialRef>,
    pub user_name: Option<String>,
    /// Where it came from and who allowed sending it unencrypted.
    pub inherited: InheritedLogin,
}

/// What a quick connect takes from the default profile of its protocol: the behaviour units and
/// the port, never a credential or a jump host. A port typed with the request wins.
pub struct QuickProfile {
    effective: Effective<'static>,
    port_typed: bool,
    newer: Option<String>,
}

impl QuickProfile {
    pub fn new(profiles: &ProtocolProfileSet, protocol: ProfileProtocol, port_typed: bool) -> Self {
        Self {
            effective: profiles.resolve_new(protocol),
            port_typed,
            newer: profiles.newer_default_block(protocol).map(str::to_owned),
        }
    }

    /// No profile: the built-in behaviour and the standard port.
    #[cfg(test)]
    pub fn builtin(protocol: ProfileProtocol) -> Self {
        Self::new(
            &ProtocolProfileSet::new(&PolicyBaseline::default()),
            protocol,
            true,
        )
    }

    /// Why a quick connect must not be made ([`ProtocolProfileSet::newer_default_block`]).
    pub fn newer_version_block(&self) -> Option<&str> {
        self.newer.as_deref()
    }

    /// The port to dial: the one typed, else the default profile's.
    pub fn port(&self, requested: u16) -> u16 {
        if self.port_typed {
            requested
        } else {
            self.effective.port().unwrap_or(requested)
        }
    }

    /// The connect timeout and attempts the default profile gives, else the built-in ones.
    pub fn connect(&self) -> ConnectAttemptsSettings {
        let builtin = ConnectAttemptsSettings::for_protocol(self.effective.protocol);
        self.effective
            .connect_attempts()
            .cloned()
            .or(builtin)
            .unwrap_or(ConnectAttemptsSettings::SSH)
    }

    pub fn rdp(&self) -> RdpSettings {
        self.effective
            .rdp
            .as_ref()
            .map_or_else(RdpSettings::builtin, |rdp| rdp.settings.clone())
    }

    pub fn vnc(&self) -> VncSettings {
        self.effective
            .vnc
            .as_ref()
            .map_or_else(VncSettings::builtin, |vnc| vnc.settings.clone())
    }

    /// Whether the tab shows the remote action bar's chords, as the default profile says.
    pub fn action_bar(&self) -> bool {
        action_bar(self.effective.remote_desktop.as_ref())
    }

    /// The title the default profile gives the tab, else the built-in one.
    pub fn tab_title(&self) -> TabTitle {
        self.effective.tab_title.settings.tab_title.clone()
    }

    /// The profile's credential and user name when the default profile allows sending them
    /// over a connection that does not encrypt them (a quick connect has no session to opt in).
    pub fn cleartext_login(&self) -> Option<QuickLogin> {
        let inherited = InheritedLogin::of(&self.effective)?;
        inherited.cleartext_allowed_by.as_ref()?;
        let login = &self.effective.login.settings;
        Some(QuickLogin {
            credential: login.credential.id().filter(|_| inherited.credential),
            user_name: login
                .name()
                .map(str::to_owned)
                .filter(|_| inherited.user_name),
            inherited,
        })
    }
}
