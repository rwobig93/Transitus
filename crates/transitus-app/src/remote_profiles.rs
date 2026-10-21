//! How RDP and VNC connects read protocol profiles: a saved session is resolved (its own units,
//! then its profile or the protocol default, then the legacy tier and the built-in baseline) at
//! every connect and reconnect, and a quick connect takes the default profile's behaviour.

use std::path::Path;

use transitus_core::model::{
    CredentialRef, ProfileProtocol, RdpSettings, RemoteDesktopUiSettings, RemoteDesktopUiSources,
    Session, SessionId, Source, VncSettings,
};
use transitus_core::profiles::protocol::{Effective, Resolved};
use transitus_core::profiles::{LegacyTier, PolicyBaseline, ProfileDefaults, ProtocolProfileSet};
use transitus_core::settings::EffectiveSettings;
use transitus_core::storage::TypedStore;
use transitus_core::tab_title::TabTitle;

use crate::credential_origin::InheritedLogin;
use crate::session::spec::{ResolvingLookup, SavedSession};

/// What a profile change reaches in an open RDP or VNC tab ([`ProfileInputs::look`]).
#[derive(Clone, Debug, PartialEq)]
pub struct RemoteLook {
    /// The remote action bar flag the tab owns; `None` follows the Settings.
    pub action_bar: Option<bool>,
    pub tab_title: TabTitle,
}

/// What a protocol profile set is built from besides the profiles on disk. Cheap to keep and
/// clone; [`load`](Self::load) reads the profiles anew, so an edit applies to the next connect.
#[derive(Clone, Debug, Default)]
pub struct ProfileInputs {
    legacy: Option<LegacyTier>,
}

impl ProfileInputs {
    /// The legacy tier of `effective`; the policy baseline carries only the terminal logging
    /// default, which RDP and VNC do not use.
    pub fn from_settings(effective: &EffectiveSettings) -> Self {
        Self {
            legacy: Some(LegacyTier::from_settings(
                effective,
                &ProfileDefaults::default(),
            )),
        }
    }

    /// The profiles under `dir` as they are now; the built-ins alone without a data directory.
    pub fn load(&self, dir: Option<&Path>) -> ProtocolProfileSet {
        match dir {
            Some(dir) => {
                ProtocolProfileSet::load(dir, &PolicyBaseline::default(), self.legacy.as_ref())
            }
            None => ProtocolProfileSet::new(&PolicyBaseline::default(), self.legacy.as_ref()),
        }
    }

    /// `saved` resolved against the profiles under `dir` as they are now.
    pub fn resolve(&self, dir: &Path, saved: SavedSession) -> ResolvedSession {
        let profiles = self.load(Some(dir));
        let effective = profiles.resolve(&saved.session);
        let action_bar = own_action_bar(effective.remote_desktop.as_ref());
        let mut session = profiles.materialise(&saved.session);
        // A title no profile sets keeps following the app-wide choice while the tab lives.
        if !from_profile(effective.tab_title.sources.tab_title) {
            session.terminal.tab_title = saved.session.terminal.tab_title.clone();
        }
        let inherited_login = InheritedLogin::of(&effective);
        ResolvedSession {
            saved: SavedSession {
                session,
                store: saved.store,
            },
            action_bar,
            inherited_login,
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
            tab_title: resolved.saved.session.terminal.tab_title,
        })
    }
}

/// Whether a profile, not the legacy tier or the built-in baseline, decided a unit.
fn from_profile(source: Source) -> bool {
    matches!(source, Source::Profile | Source::DefaultProfile)
}

/// Whether a session or a profile decided a unit: the tab then keeps that value, where a unit
/// from the legacy tier follows the Settings rows it still comes from.
pub fn decided_by_tab(source: Source) -> bool {
    source == Source::Session || from_profile(source)
}

/// The remote action bar flag a tab owns: `Some` when a session or a profile decided it.
fn own_action_bar(
    unit: Option<&Resolved<RemoteDesktopUiSettings, RemoteDesktopUiSources>>,
) -> Option<bool> {
    let unit = unit?;
    decided_by_tab(unit.sources.action_bar).then_some(unit.settings.action_bar)
}

/// A saved session with every unit at its effective value, and what resolves the sessions it
/// jumps through.
pub struct ResolvedSession {
    /// The session with every unit at its effective value, and the store it was read from.
    pub saved: SavedSession,
    /// The remote action bar flag the tab owns; `None` follows the Settings.
    pub action_bar: Option<bool>,
    /// What of the session's login a protocol profile gave, read before the session was
    /// materialised (which makes every unit look like the session's own).
    pub inherited_login: Option<InheritedLogin>,
    profiles: ProtocolProfileSet,
}

impl ResolvedSession {
    /// Resolves jump-host sessions through the store and the same profiles.
    pub fn lookup(&self) -> ResolvingLookup<'_, TypedStore<Session>> {
        ResolvingLookup::new(&self.saved.store, &self.profiles)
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
}

impl QuickProfile {
    pub fn new(profiles: &ProtocolProfileSet, protocol: ProfileProtocol, port_typed: bool) -> Self {
        Self {
            effective: profiles.resolve_new(protocol),
            port_typed,
        }
    }

    /// No profile: the built-in behaviour and the standard port.
    #[cfg(test)]
    pub fn builtin(protocol: ProfileProtocol) -> Self {
        Self::new(
            &ProtocolProfileSet::new(&PolicyBaseline::default(), None),
            protocol,
            true,
        )
    }

    /// The port to dial: the one typed, else the default profile's.
    pub fn port(&self, requested: u16) -> u16 {
        if self.port_typed {
            requested
        } else {
            self.effective.port().unwrap_or(requested)
        }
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

    /// The remote action bar flag the default profile gives the tab; `None` follows the Settings.
    pub fn action_bar(&self) -> Option<bool> {
        own_action_bar(self.effective.remote_desktop.as_ref())
    }

    /// The title a profile sets; otherwise the sentinel that follows the app-wide choice.
    pub fn tab_title(&self) -> TabTitle {
        let title = &self.effective.tab_title;
        if from_profile(title.sources.tab_title) {
            title.settings.tab_title.clone()
        } else {
            TabTitle::default()
        }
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

/// Saves `session` as a file that leaves its port to inheritance. Stored sessions write the
/// standard port while it is unset (the format of the build before inheritance), so a port from
/// a profile only reaches a stored session once that rule goes.
#[cfg(test)]
pub fn save_inheriting_port(store: &TypedStore<Session>, session: &Session) {
    store.save(session).expect("save the session");
    let path = store.dir().join(format!("{}.toml", session.id.0));
    let text = std::fs::read_to_string(&path).expect("read the session file");
    let kept: String = text
        .lines()
        .filter(|line| !line.starts_with("port = "))
        .flat_map(|line| [line, "\n"])
        .collect();
    std::fs::write(&path, kept).expect("write the session file");
}
