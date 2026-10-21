//! The custom payload of a keepalive profile reaches the server on every transport that
//! supports it (direct SSH, SSH through a jump host, Telnet), only once the user has been idle,
//! and comes from the session's own profile before the default. The in-process servers echo what
//! they receive, so the payload shows on the terminal screen.

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use transitus_core::model::{
    CustomKeepalive, KeepaliveProfile, KeepaliveProfileId, KeepaliveSequence, ProfileChoice,
    ProxyRef, Session, SessionId, SshProtocolProfile, TelnetProtocolProfile,
};
use transitus_core::profiles::Profiles as Stores;
use transitus_core::profiles::protocol::ProtocolKind;
use transitus_core::settings::ProxyMode;
use transitus_core::storage::TypedStore;
use transitus_serial::fake::FakeBackend;
use transitus_ssh::verifier::{HostKeyVerifier, PinnedHostKeys};

use super::{
    ConnectSpec, Harness, SSH_PASSWORD, SshServer, TabId, TelnetServer, connect, is_connected,
    quick_over, saved, screen, ssh_config, states_until, system, wait_for_screen,
};
use crate::panels::session_tree::QuickProtocol;
use crate::session::prompt::PromptHub;
use crate::session::spec::profiles_in;

const QUICK: Duration = Duration::from_millis(100);
const PATIENT: Duration = Duration::from_millis(600);

struct Profiles {
    dir: tempfile::TempDir,
}

impl Profiles {
    fn new() -> Self {
        Self {
            dir: tempfile::tempdir().expect("tempdir"),
        }
    }

    fn path(&self) -> &Path {
        self.dir.path()
    }

    /// Saves a profile sending `payload` after `idle` of inactivity, every 100 ms.
    fn add(&self, payload: KeepaliveSequence, idle: Duration) -> KeepaliveProfile {
        let profile = KeepaliveProfile {
            id: KeepaliveProfileId::random(),
            name: "keepalive".into(),
            protocol_keepalive: None,
            protocol_keepalive_count_max: None,
            tcp_keepalive: None,
            custom: Some(CustomKeepalive {
                payload,
                interval: QUICK,
                idle_threshold: idle,
            }),
            schema_version: KeepaliveProfile::SCHEMA_VERSION,
        };
        TypedStore::<KeepaliveProfile>::open(self.path(), 1)
            .expect("store")
            .save(&profile)
            .expect("save");
        profile
    }

    /// Makes `profile` the keepalive of the SSH and Telnet default profiles, where the default
    /// keepalive lives.
    fn make_default(&self, profile: &KeepaliveProfile) {
        let keepalive = Some(ProfileChoice::Use(profile.id));
        let mut ssh = SshProtocolProfile::empty("Default".to_owned());
        ssh.keepalive.keepalive = keepalive;
        self.default_profile(&ssh);
        let mut telnet = TelnetProtocolProfile::empty("Default".to_owned());
        telnet.keepalive.keepalive = keepalive;
        self.default_profile(&telnet);
    }

    fn default_profile<P: ProtocolKind>(&self, profile: &P) {
        let mut profiles = Stores::<P>::open(self.path()).expect("open");
        profiles.store.save(profile).expect("save");
        profiles.set_default(Some(profile.id())).expect("default");
    }

    fn harness(&self, ssh: Option<&SshServer>) -> Harness {
        let (hub, rx) = PromptHub::new();
        let verifier: Arc<dyn HostKeyVerifier> = Arc::new(PinnedHostKeys::new(
            ssh.map(|server| server.host_key.clone()),
        ));
        let mut connector = system(verifier, hub, FakeBackend::new());
        connector.env.data_dir = Some(self.path().to_path_buf());
        Harness::new(connector).answering(rx, Some(SSH_PASSWORD))
    }

    /// A quick SSH connect to `server` as alice, resolved over the profiles stored here (the
    /// default keepalive profile reaches it through the resolver).
    fn ssh_spec(&self, server: &SshServer) -> ConnectSpec {
        quick_over(
            &profiles_in(self.path()),
            QuickProtocol::Ssh,
            server.addr.port(),
        )
        .with_username("alice")
    }

    /// A quick Telnet connect to `server`, resolved over the profiles stored here.
    fn telnet_spec(&self, server: &TelnetServer) -> ConnectSpec {
        quick_over(
            &profiles_in(self.path()),
            QuickProtocol::Telnet,
            server.addr.port(),
        )
    }
}

fn literal(marker: &str) -> KeepaliveSequence {
    KeepaliveSequence::Text(marker.into())
}

async fn pump_for(h: &mut Harness, span: Duration) {
    let end = Instant::now() + span;
    while Instant::now() < end {
        h.pump();
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// Types for `span` without ever pausing for the idle threshold.
async fn type_for(h: &mut Harness, tab: TabId, span: Duration) {
    let end = Instant::now() + span;
    while Instant::now() < end {
        assert!(h.sessions.send(tab, b"x"));
        pump_for(h, Duration::from_millis(50)).await;
    }
}

/// With the idle threshold at [`PATIENT`], the payload stays away while the user types and
/// arrives once they stop.
async fn idle_only(h: &mut Harness, tab: TabId, marker: &str) {
    states_until(h, tab, is_connected).await;
    type_for(h, tab, PATIENT + PATIENT).await;
    assert!(
        !screen(h, tab).contains(marker),
        "sent while the user was typing"
    );
    wait_for_screen(h, tab, marker).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn direct_ssh_sends_the_custom_payload_when_idle_and_not_while_typing() {
    let server = SshServer::start().await;
    let profiles = Profiles::new();
    profiles.make_default(&profiles.add(literal("SSHKA"), PATIENT));
    let mut h = profiles.harness(Some(&server));

    let tab = connect(&mut h, profiles.ssh_spec(&server));

    idle_only(&mut h, tab, "SSHKA").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ssh_through_a_jump_host_sends_the_custom_payload_when_idle_and_not_while_typing() {
    let server = SshServer::start().await;
    let port = server.addr.port();
    let profiles = Profiles::new();
    profiles.make_default(&profiles.add(literal("CHAINKA"), PATIENT));
    let jump = saved("bastion", ssh_config(port, None));
    let target = saved("inner", ssh_config(port, Some(ProxyRef::Session(jump.id))));
    let store: HashMap<SessionId, Session> =
        [(jump.id, jump.clone()), (target.id, target.clone())].into();
    let spec = ConnectSpec::from_session(
        &target,
        &profiles_in(profiles.path()),
        &store,
        &ProxyMode::System,
        false,
    )
    .expect("chain")
    .with_username("alice");
    let mut h = profiles.harness(Some(&server));

    let tab = connect(&mut h, spec);

    idle_only(&mut h, tab, "CHAINKA").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn telnet_sends_the_custom_payload_when_idle_and_not_while_typing() {
    let server = TelnetServer::start().await;
    let profiles = Profiles::new();
    profiles.make_default(&profiles.add(literal("TELNETKA"), PATIENT));
    let mut h = profiles.harness(None);

    let tab = connect(&mut h, profiles.telnet_spec(&server));

    idle_only(&mut h, tab, "TELNETKA").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_sessions_keepalive_profile_is_used_instead_of_the_default() {
    let server = TelnetServer::start().await;
    let profiles = Profiles::new();
    profiles.make_default(&profiles.add(literal("DEFAULTKA"), QUICK));
    let chosen = profiles.add(literal("CHOSENKA"), QUICK);
    let mut spec = profiles.telnet_spec(&server);
    spec.terminal.keepalive_profile = Some(ProfileChoice::Use(chosen.id));
    let mut h = profiles.harness(None);

    let tab = connect(&mut h, spec);
    states_until(&mut h, tab, is_connected).await;

    wait_for_screen(&mut h, tab, "CHOSENKA").await;
    pump_for(&mut h, QUICK * 5).await;
    assert!(!screen(&mut h, tab).contains("DEFAULTKA"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unknown_key_name_sends_nothing_and_keeps_the_session_connected() {
    let server = TelnetServer::start().await;
    let profiles = Profiles::new();
    profiles.make_default(&profiles.add(KeepaliveSequence::Keys(vec!["Hyper".into()]), QUICK));
    let mut h = profiles.harness(None);

    let tab = connect(&mut h, profiles.telnet_spec(&server));
    states_until(&mut h, tab, is_connected).await;
    pump_for(&mut h, QUICK * 5).await;

    assert!(is_connected(&super::state(&h, tab)));
    assert!(h.sessions.send(tab, b"still-here"));
    wait_for_screen(&mut h, tab, "still-here").await;
    assert!(!screen(&mut h, tab).contains("Hyper"));
}
