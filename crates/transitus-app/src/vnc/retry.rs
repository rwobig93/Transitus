//! The automatic reconnect of a saved VNC tab follows its saved session ([`SavedRetry`]).
//!
//! Before each automatic reconnect the connection reads the saved session again: an edited
//! jump route, security choice or username applies to that attempt, and the tab follows the
//! edit (route, standing warnings, title, scaling, view-only). What only a manual Reconnect may
//! do stops the retries instead, with the reason as the tab's failure: a deleted, retyped or
//! unreadable session, another host or port, another credential, a credential the vault cannot
//! give now, a password typed in the dialog for another route, a jump host login the tab could
//! not open.
//! The server identity is checked on every attempt as on any connect, so a new or changed
//! identity is still asked about in a dialog over the tab's window.

use std::sync::Arc;

use transitus_proto::attempts::ConnectAttempts;
use transitus_rfb::security::IdentityPrompter;
use transitus_rfb::session::{Respec, RespecHook};
use zeroize::Zeroizing;

use super::connect::{Follow, Recipe, VncIo, VncTarget};
use crate::remote_profiles::RemoteTarget;
use crate::session::spec::{SavedStop, folder_for_title};
use crate::strings;
use crate::workspace::{TabId, TitleRule};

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
    /// The tab whose questions a new jump route asks.
    tab: TabId,
    prompter: Arc<dyn IdentityPrompter>,
    retargets: Retargets,
}

impl SavedRetry {
    pub fn new(
        follow: Follow,
        running: Arc<Recipe>,
        typed: Option<&[u8]>,
        tab: TabId,
        prompter: Arc<dyn IdentityPrompter>,
        retargets: Retargets,
    ) -> Self {
        Self {
            follow,
            typed: typed.map(|password| Zeroizing::new(password.to_vec())),
            typed_for: running.target.clone(),
            running,
            tab,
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
        if !target.host.eq_ignore_ascii_case(&running.host) || target.port != running.port {
            return Err(strings::VNC_RETRY_STOP_ENDPOINT.to_owned());
        }
        if target == *running {
            return Ok(Respec::Keep);
        }
        // An edited reconnect count applies from this reconnect on, as for RDP.
        let attempts =
            (target.connect != running.connect).then(|| ConnectAttempts::from(&target.connect));
        if target.connects_like(running) {
            let recipe = self.running.with_target(target);
            self.follow_up(recipe);
            return Ok(attempts.map_or(Respec::Keep, Respec::Attempts));
        }
        let mut recipe = self.running.with_target(target);
        // The tab's chain connector logs into the jump hosts as the user it was opened for; a
        // new route or another hop user needs a connector of its own.
        if recipe.target.chain.is_some()
            && (self.running.chains.is_none() || !recipe.target.hops_like(running))
        {
            let username = recipe.target.hop_username(recipe.stored_username());
            recipe.chains = self
                .follow
                .chains
                .as_ref()
                .and_then(|source| source(&username, Some(self.tab)));
            if recipe.chains.is_none() {
                return Err(strings::VNC_RETRY_STOP_JUMP_LOGIN.to_owned());
            }
        }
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
            attempts,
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
        VncDisplaySettings, VncSecurityPreference, VncSessionConfig,
    };
    use transitus_core::settings::ProxyMode;
    use transitus_core::storage::TypedStore;
    use transitus_rfb::security::{MemoryPinStore, NoIdentityPrompter};
    use transitus_rfb::session::ReconnectPolicy;
    use transitus_ssh::jump::ChainConnector;

    use super::*;
    use crate::session::ChainSource;
    use crate::session::spec::SavedResolver;
    use crate::session::test_support::NoHops;

    const TAB: u64 = 7;

    /// Who a chain source was asked to open a connector for: the hop user and the tab.
    type Asked = Arc<Mutex<Vec<(String, Option<TabId>)>>>;

    fn chain_source() -> (ChainSource, Asked) {
        let asked = Asked::default();
        let log = asked.clone();
        let source: ChainSource = Arc::new(move |username, tab| {
            log.lock().expect("log").push((username.to_owned(), tab));
            Some(ChainConnector::new(Arc::new(NoHops)))
        });
        (source, asked)
    }

    fn session(name: &str, protocol: ProtocolConfig) -> Session {
        Session {
            accent: None,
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
        vnc_as("Desk.lan", port, proxy, "ops")
    }

    fn vnc_as(host: &str, port: u16, proxy: Option<ProxyRef>, username: &str) -> ProtocolConfig {
        ProtocolConfig::Vnc(VncSessionConfig {
            connect_timeout_secs: None,
            connect_attempts: None,
            host: host.into(),
            port: Some(port),
            display: VncDisplaySettings {
                username: Some(username.into()),
                ..VncDisplaySettings::default()
            }
            .into(),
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
        /// Who the chain source was asked for; empty without one.
        asked: Asked,
    }

    impl Fixture {
        /// Without a chain source: an edited jump route cannot be followed.
        fn new() -> Self {
            Self::build(None)
        }

        fn with_chain_source() -> Self {
            let (source, asked) = chain_source();
            let mut fixture = Self::build(Some(source));
            fixture.asked = asked;
            fixture
        }

        fn build(chains: Option<ChainSource>) -> Self {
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
            let resolved =
                crate::remote_profiles::ProfileInputs::default().resolve(dir.path(), saved);
            let target = VncTarget::from_resolved(&resolved, &ProxyMode::System, false)
                .expect("VNC")
                .expect("resolves");
            let follow = Follow {
                saved: SavedResolver::for_key(Some(dir.path()), &target.key.to_string())
                    .expect("a saved key"),
                proxy: ProxyMode::System,
                locked_proxy: false,
                profiles: crate::remote_profiles::ProfileInputs::default(),
                chains,
            };
            let recipe = Recipe {
                target,
                vault: None,
                sources: crate::session_lock::ExternalSources::default(),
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
                TabId::test(TAB),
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
                asked: Asked::default(),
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
    fn a_default_profile_that_moves_the_port_stops_the_retries() {
        use transitus_core::model::VncProtocolProfile;
        use transitus_core::profiles::Profiles;

        let mut fixture = Fixture::new();
        let mut inheriting = fixture.desktop.clone();
        if let ProtocolConfig::Vnc(config) = &mut inheriting.protocol {
            config.port = None;
        }
        let store = TypedStore::<Session>::open(fixture.dir.path(), 3).expect("store");
        store.save(&inheriting).expect("save the session");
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

        assert_eq!(
            stopped(fixture.retry.respec()).as_deref(),
            Some(strings::VNC_RETRY_STOP_ENDPOINT)
        );
    }

    #[test]
    fn an_edited_attempt_count_applies_to_the_reconnect_once_and_keeps_the_connection() {
        let mut fixture = Fixture::new();
        let mut edited = fixture.desktop.clone();
        if let ProtocolConfig::Vnc(config) = &mut edited.protocol {
            config.connect_attempts = Some(7);
        }
        fixture.save(&edited);

        let Respec::Attempts(attempts) = fixture.retry.respec() else {
            panic!("the new count applies without a new connection");
        };
        assert_eq!(attempts.attempts(), 7);
        assert!(
            matches!(fixture.retry.respec(), Respec::Keep),
            "applied once"
        );
        assert_eq!(fixture.reported.lock().expect("log").len(), 1);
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
    fn an_edited_host_or_port_stops_the_retries_and_tells_the_tab_nothing() {
        let mut fixture = Fixture::new();
        let mut moved = fixture.desktop.clone();
        for protocol in [
            vnc(5901, None),
            vnc_as("other.lan", 5900, None, "ops"),
            vnc_as("other.lan", 5901, None, "ops"),
        ] {
            moved.protocol = protocol;
            fixture.save(&moved);
            assert_eq!(
                stopped(fixture.retry.respec()).as_deref(),
                Some(strings::VNC_RETRY_STOP_ENDPOINT)
            );
        }
        assert!(fixture.ports().is_empty());
    }

    #[test]
    fn a_host_edited_only_in_case_is_followed() {
        let mut fixture = Fixture::new();
        let mut recased = fixture.desktop.clone();
        recased.protocol = vnc_as("DESK.lan", 5900, None, "ops");
        fixture.save(&recased);

        assert!(matches!(fixture.retry.respec(), Respec::Replace { .. }));
        let reported = fixture.reported.lock().expect("log");
        assert_eq!(reported.len(), 1);
        assert_eq!(reported[0].target.host, "DESK.lan");
    }

    #[test]
    fn a_new_jump_host_to_the_same_endpoint_is_followed_with_a_connector_for_the_tab() {
        let mut fixture = Fixture::with_chain_source();
        let mut jumping = fixture.desktop.clone();
        jumping.protocol = vnc(5900, Some(ProxyRef::Session(fixture.jump.id)));
        fixture.save(&jumping);

        assert!(matches!(fixture.retry.respec(), Respec::Replace { .. }));
        assert_eq!(
            *fixture.asked.lock().expect("log"),
            [("ops".to_owned(), Some(TabId::test(TAB)))]
        );
        {
            let reported = fixture.reported.lock().expect("log");
            assert_eq!(reported.len(), 1);
            assert!(reported[0].target.chain.is_some());
            assert!(reported[0].chains.is_some(), "the retry opens the route");
        }
        assert!(matches!(fixture.retry.respec(), Respec::Keep));
        assert_eq!(fixture.asked.lock().expect("log").len(), 1, "once");
    }

    #[test]
    fn another_hop_user_gets_a_connector_of_its_own_and_the_same_user_keeps_the_running_one() {
        let mut fixture = Fixture::with_chain_source();
        let jump = Some(ProxyRef::Session(fixture.jump.id));
        let mut edited = fixture.desktop.clone();
        edited.protocol = vnc_as("Desk.lan", 5900, jump.clone(), "ops");
        fixture.save(&edited);
        assert!(matches!(fixture.retry.respec(), Respec::Replace { .. }));

        // Another security choice for the same hop user: the connector in use serves it.
        if let ProtocolConfig::Vnc(config) = &mut edited.protocol {
            config.display.security = Some(VncSecurityPreference::VncAuth);
        }
        fixture.save(&edited);
        assert!(matches!(fixture.retry.respec(), Respec::Replace { .. }));
        assert_eq!(fixture.asked.lock().expect("log").len(), 1);

        edited.protocol = vnc_as("Desk.lan", 5900, jump, "root");
        fixture.save(&edited);
        assert!(matches!(fixture.retry.respec(), Respec::Replace { .. }));
        let asked = fixture.asked.lock().expect("log");
        assert_eq!(asked.len(), 2);
        assert_eq!(asked[1], ("root".to_owned(), Some(TabId::test(TAB))));
    }

    #[test]
    fn a_password_typed_for_a_direct_route_is_not_sent_through_a_new_jump_host() {
        let mut fixture = Fixture::with_chain_source();
        fixture.retry.typed = Some(Zeroizing::new(b"typed".to_vec()));
        let mut jumping = fixture.desktop.clone();
        jumping.protocol = vnc(5900, Some(ProxyRef::Session(fixture.jump.id)));
        fixture.save(&jumping);

        assert_eq!(
            stopped(fixture.retry.respec()).as_deref(),
            Some(strings::VNC_RETRY_STOP_TYPED)
        );
    }

    #[test]
    fn a_new_jump_host_without_a_chain_source_or_another_protocol_stops_the_retries() {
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
