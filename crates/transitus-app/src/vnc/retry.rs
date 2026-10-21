//! The automatic reconnect of a saved VNC tab follows its saved session ([`SavedRetry`]).
//!
//! Before each automatic reconnect the connection reads the saved session again: an edited
//! host, port, jump chain, security choice or username applies to that attempt, and the tab
//! follows the edit (endpoint, standing warnings, title, scaling, view-only). What only a manual
//! Reconnect may do stops the retries instead, with the reason as the tab's failure: a deleted,
//! retyped or unreadable session, another credential, a credential the vault cannot give now,
//! a password typed in the dialog for another server, a jump host login the tab did not open.
//! The server identity is checked on every attempt as on any connect, so a new or changed
//! identity is still asked about in a dialog over the tab's window.

use std::sync::Arc;

use transitus_rfb::security::IdentityPrompter;
use transitus_rfb::session::{Respec, RespecHook};
use zeroize::Zeroizing;

use super::connect::{Follow, Recipe, VncIo, VncTarget};
use crate::session::spec::{SavedStop, folder_for_title};
use crate::strings;
use crate::workspace::TitleRule;

/// Hears the recipe an automatic reconnect switched the tab to and the tab's title rule for it;
/// false when nobody listens any more.
pub type Retargets = Box<dyn Fn(Arc<Recipe>, TitleRule) -> bool + Send + Sync>;

/// What a saved tab's connection started with, which each automatic reconnect compares the
/// saved session to.
pub struct SavedRetry {
    follow: Follow,
    /// What the connection connects with now.
    running: Arc<Recipe>,
    /// The password typed into the tab, sent only to the server it was typed for.
    typed: Option<Zeroizing<Vec<u8>>>,
    typed_for: VncTarget,
    prompter: Arc<dyn IdentityPrompter>,
    retargets: Retargets,
}

impl SavedRetry {
    pub fn new(
        follow: Follow,
        running: Arc<Recipe>,
        typed: Option<&[u8]>,
        prompter: Arc<dyn IdentityPrompter>,
        retargets: Retargets,
    ) -> Self {
        Self {
            follow,
            typed: typed.map(|password| Zeroizing::new(password.to_vec())),
            typed_for: running.target.clone(),
            running,
            prompter,
            retargets,
        }
    }

    /// The hook the connection asks before each automatic reconnect.
    pub fn hook(mut self) -> RespecHook<Box<dyn VncIo>> {
        Box::new(move |_attempt| Box::pin(std::future::ready(self.respec())))
    }

    fn respec(&mut self) -> Respec<Box<dyn VncIo>> {
        self.next().unwrap_or_else(|reason| {
            tracing::info!(%reason, "the saved VNC session stops the automatic reconnect");
            Respec::Stop(reason)
        })
    }

    /// What the coming reconnect connects with; the error is why the retries stop.
    fn next(&mut self) -> Result<Respec<Box<dyn VncIo>>, String> {
        let stopped = |stop: SavedStop| strings::saved_stop(&stop);
        let saved = self.follow.saved.read().map_err(stopped)?;
        let follow = &self.follow;
        let resolved = follow.profiles.resolve(follow.saved.dir(), saved);
        let saved = &resolved.saved;
        let mut target = VncTarget::from_resolved(&resolved, &follow.proxy, follow.locked_proxy)
            .ok_or_else(|| {
                stopped(SavedStop::ProtocolChanged(
                    saved.session.protocol.kind_label(),
                ))
            })?
            .map_err(|reason| strings::vnc_retry_stop_route(&reason))?;
        target.folder = folder_for_title(follow.saved.dir(), &saved.session);
        target.action_bar = resolved.action_bar;
        let running = &self.running.target;
        if target.credential != running.credential {
            return Err(strings::VNC_RETRY_STOP_CREDENTIAL.to_owned());
        }
        if target == *running {
            return Ok(Respec::Keep);
        }
        if target.connects_like(running) {
            let recipe = self.running.with_target(target);
            self.follow_up(recipe);
            return Ok(Respec::Keep);
        }
        // The tab's chain connector logs into the jump hosts as the user it was opened for.
        if target.chain.is_some() && (self.running.chains.is_none() || !target.hops_like(running)) {
            return Err(strings::VNC_RETRY_STOP_JUMP_LOGIN.to_owned());
        }
        let recipe = self.running.with_target(target);
        let typed = self
            .typed
            .as_deref()
            .filter(|_| recipe.target.same_endpoint(&self.typed_for))
            .map(Vec::as_slice);
        if typed.is_none() {
            if self.typed.is_some() && recipe.target.credential.is_none() {
                return Err(strings::VNC_RETRY_STOP_TYPED.to_owned());
            }
            if recipe.credential_unreadable() {
                return Err(strings::VNC_RETRY_STOP_VAULT.to_owned());
            }
        }
        let connect = recipe
            .connector()
            .map_err(|reason| strings::vnc_retry_stop_route(&reason))?;
        let negotiator = recipe.negotiator(typed, self.prompter.clone());
        self.follow_up(recipe);
        Ok(Respec::Replace {
            connect,
            negotiator,
        })
    }

    /// Connects with `recipe` from now on and tells the tab.
    fn follow_up(&mut self, recipe: Recipe) {
        let rule = recipe.target.title_rule(recipe.vault.as_deref());
        self.running = Arc::new(recipe);
        (self.retargets)(self.running.clone(), rule);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use transitus_core::model::{
        FolderId, ProtocolConfig, ProxyRef, Session, SessionId, SshSessionConfig, TerminalSettings,
        VncDisplaySettings, VncSessionConfig,
    };
    use transitus_core::settings::ProxyMode;
    use transitus_core::storage::TypedStore;
    use transitus_rfb::security::{MemoryPinStore, NoIdentityPrompter};
    use transitus_rfb::session::ReconnectPolicy;

    use super::*;
    use crate::session::spec::SavedResolver;

    fn session(name: &str, protocol: ProtocolConfig) -> Session {
        Session {
            id: SessionId::random(),
            name: name.into(),
            folder: Some(FolderId::random()),
            tags: Vec::new(),
            protocol,
            schema_version: Session::SCHEMA_VERSION,
            description: String::new(),
            notes: String::new(),
            protocol_profile: None,
            terminal: TerminalSettings::default(),
            order: None,
        }
    }

    fn vnc(port: u16, proxy: Option<ProxyRef>) -> ProtocolConfig {
        ProtocolConfig::Vnc(VncSessionConfig {
            host: "127.0.0.1".into(),
            port: Some(port),
            display: VncDisplaySettings::default().into(),
            credential: None,
            proxy: proxy.map(Into::into),
            action_bar: None,
            allow_cleartext_credential: None,
        })
    }

    /// A saved direct VNC session, a jump host session beside it and the hook of a tab that
    /// connected the VNC session; the recipes the hook reported land in the vector.
    struct Fixture {
        dir: tempfile::TempDir,
        desktop: Session,
        jump: Session,
        retry: SavedRetry,
        reported: Arc<Mutex<Vec<Arc<Recipe>>>>,
    }

    impl Fixture {
        fn new() -> Self {
            let dir = tempfile::tempdir().expect("tempdir");
            let desktop = session("desktop", vnc(5900, None));
            let jump = session(
                "bastion",
                ProtocolConfig::Ssh(SshSessionConfig {
                    host: "bastion.lan".into(),
                    port: Some(22),
                    ..Default::default()
                }),
            );
            let fixture_store = TypedStore::<Session>::open(dir.path(), 3).expect("store");
            fixture_store.save(&desktop).expect("save");
            fixture_store.save(&jump).expect("save");
            // The tab connected the session as resolved, like every saved connect.
            let saved =
                crate::session::spec::SavedSession::found(dir.path(), desktop.id).expect("saved");
            let resolved = crate::remote_profiles::ProfileInputs.resolve(dir.path(), saved);
            let target = VncTarget::from_resolved(&resolved, &ProxyMode::System, false)
                .expect("VNC")
                .expect("resolves");
            let follow = Follow {
                saved: SavedResolver::for_key(Some(dir.path()), &target.key.to_string())
                    .expect("a saved key"),
                proxy: ProxyMode::System,
                locked_proxy: false,
                profiles: crate::remote_profiles::ProfileInputs,
            };
            let recipe = Recipe {
                target,
                vault: None,
                pins: Arc::new(MemoryPinStore::new()),
                forbid_changed_identity_update: false,
                chains: None,
                policy: ReconnectPolicy::default(),
                follow: Some(follow.clone()),
            };
            let reported = Arc::new(Mutex::new(Vec::new()));
            let log = reported.clone();
            let retry = SavedRetry::new(
                follow,
                Arc::new(recipe),
                None,
                Arc::new(NoIdentityPrompter),
                Box::new(move |recipe, _| {
                    log.lock().expect("log").push(recipe);
                    true
                }),
            );
            Self {
                dir,
                desktop,
                jump,
                retry,
                reported,
            }
        }

        fn save(&self, session: &Session) {
            TypedStore::<Session>::open(self.dir.path(), 3)
                .expect("store")
                .save(session)
                .expect("save");
        }

        fn ports(&self) -> Vec<u16> {
            let reported = self.reported.lock().expect("log");
            reported.iter().map(|recipe| recipe.target.port).collect()
        }
    }

    fn stopped(respec: Respec<Box<dyn VncIo>>) -> Option<String> {
        match respec {
            Respec::Stop(reason) => Some(reason),
            _ => None,
        }
    }

    #[test]
    fn an_unchanged_session_keeps_the_connection_and_tells_the_tab_nothing() {
        let mut fixture = Fixture::new();
        assert!(matches!(fixture.retry.respec(), Respec::Keep));
        assert!(fixture.ports().is_empty());
    }

    #[test]
    fn an_edited_default_profile_replaces_the_connection_and_the_next_read_keeps_it() {
        use transitus_core::model::VncProtocolProfile;
        use transitus_core::profiles::Profiles;

        let mut fixture = Fixture::new();
        let mut inheriting = fixture.desktop.clone();
        if let ProtocolConfig::Vnc(config) = &mut inheriting.protocol {
            config.port = None;
        }
        let store = TypedStore::<Session>::open(fixture.dir.path(), 3).expect("store");
        crate::remote_profiles::save_inheriting_port(&store, &inheriting);
        assert!(
            matches!(fixture.retry.respec(), Respec::Keep),
            "the standard port"
        );

        let mut profile = VncProtocolProfile::empty("Lab".into());
        profile.endpoint.port = Some(5902);
        let mut profiles =
            Profiles::<VncProtocolProfile>::open(fixture.dir.path()).expect("profiles");
        profiles.store.save(&profile).expect("save the profile");
        profiles.set_default(Some(profile.id)).expect("default");

        assert!(matches!(fixture.retry.respec(), Respec::Replace { .. }));
        assert_eq!(fixture.ports(), [5902]);
        assert!(matches!(fixture.retry.respec(), Respec::Keep));
    }

    #[test]
    fn a_rename_keeps_the_connection_and_the_tab_follows_it() {
        let mut fixture = Fixture::new();
        let mut renamed = fixture.desktop.clone();
        renamed.name = "renamed".into();
        fixture.save(&renamed);

        assert!(matches!(fixture.retry.respec(), Respec::Keep));
        let reported = fixture.reported.lock().expect("log");
        assert_eq!(reported.len(), 1);
        assert_eq!(reported[0].target.title, "renamed");
    }

    #[test]
    fn an_edited_port_replaces_the_connection_and_the_next_read_keeps_it() {
        let mut fixture = Fixture::new();
        let mut moved = fixture.desktop.clone();
        moved.protocol = vnc(5901, None);
        fixture.save(&moved);

        assert!(matches!(fixture.retry.respec(), Respec::Replace { .. }));
        assert_eq!(fixture.ports(), [5901]);
        assert!(matches!(fixture.retry.respec(), Respec::Keep));
        assert_eq!(fixture.ports(), [5901], "nothing new to tell");
    }

    #[test]
    fn a_new_jump_host_or_another_protocol_stops_the_retries() {
        let mut fixture = Fixture::new();
        let mut jumping = fixture.desktop.clone();
        jumping.protocol = vnc(5900, Some(ProxyRef::Session(fixture.jump.id)));
        fixture.save(&jumping);
        assert_eq!(
            stopped(fixture.retry.respec()).as_deref(),
            Some(strings::VNC_RETRY_STOP_JUMP_LOGIN)
        );

        let mut retyped = fixture.desktop.clone();
        retyped.protocol = fixture.jump.protocol.clone();
        fixture.save(&retyped);
        assert_eq!(
            stopped(fixture.retry.respec()),
            Some(strings::saved_stop(&SavedStop::ProtocolChanged("SSH")))
        );
        assert!(fixture.ports().is_empty());
    }
}
