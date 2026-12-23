use std::collections::HashMap;

use transitus_core::model::{
    CredentialRef, ProxyRef, SshProtocolProfile, SshSessionConfig, TerminalSettings,
};
use transitus_core::profiles::{PolicyBaseline, Profiles};
use transitus_ssh::jump::MAX_CHAIN_HOPS;

use super::*;

/// An SSH session that sets nothing but its host and `proxy`.
fn ssh(name: &str, proxy: Option<ProxyChoice>) -> Session {
    Session {
        accent: None,
        id: SessionId::random(),
        name: name.into(),
        folder: None,
        tags: Vec::new(),
        protocol: ProtocolConfig::Ssh(SshSessionConfig {
            connect_timeout_secs: None,
            connect_attempts: None,
            host: format!("{name}.lan"),
            port: None,
            auth_method: None,
            algorithm_profile: None,
            credential: None,
            proxy,
            username: None,
            transfer_mode: None,
            transfer_limit: None,
            options: Default::default(),
        }),
        schema_version: Session::SCHEMA_VERSION,
        description: String::new(),
        notes: String::new(),
        protocol_profile: None,
        terminal: TerminalSettings::default(),
        order: None,
    }
}

fn via(session: &Session) -> ProxyChoice {
    ProxyChoice::Via(ProxyRef::Session(session.id))
}

fn lookup(sessions: &[&Session]) -> HashMap<SessionId, Session> {
    sessions.iter().map(|s| (s.id, (*s).clone())).collect()
}

/// The SSH default profile `profile`, saved in a new data directory, and the set read from it.
fn default_profile(profile: &SshProtocolProfile) -> (tempfile::TempDir, ProtocolProfileSet) {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut profiles = Profiles::<SshProtocolProfile>::open(dir.path()).expect("profiles");
    profiles.store.save(profile).expect("save");
    profiles.set_default(Some(profile.id)).expect("default");
    let set = ProtocolProfileSet::load(dir.path(), &PolicyBaseline::default());
    (dir, set)
}

#[test]
fn a_loop_that_exists_only_through_a_profile_is_refused() {
    let jump = ssh("S", None);
    let target = ssh("A", None);
    let mut profile = SshProtocolProfile::empty("Through S".into());
    profile.connect_through.connect_through = Some(via(&jump));
    let (_dir, profiles) = default_profile(&profile);
    let sessions = lookup(&[&jump, &target]);

    assert!(ProxyChain::resolve(target.id, &sessions).is_ok());
    let error = ProxyChain::resolve(target.id, &ResolvingLookup::new(&sessions, &profiles))
        .expect_err("a loop");

    assert_eq!(error.to_string(), "cycle detected: A -> S -> S");
}

#[test]
fn a_jump_host_from_a_profile_is_dialled_with_its_resolved_port_credential_and_user() {
    let jump = ssh("S", Some(ProxyChoice::Direct));
    let target = ssh("A", None);
    let credential = CredentialRef::random();
    let mut profile = SshProtocolProfile::empty("Through S".into());
    profile.connect_through.connect_through = Some(via(&jump));
    profile.endpoint.port = Some(2222);
    profile.login.credential = Some(credential.into());
    profile.login.user_name = Some("jumper".into());
    let (_dir, profiles) = default_profile(&profile);
    let sessions = lookup(&[&jump, &target]);

    let chain = ProxyChain::resolve(target.id, &ResolvingLookup::new(&sessions, &profiles))
        .expect("a chain");

    let [JumpHop::Ssh(hop)] = chain.hops() else {
        panic!("{chain:?}");
    };
    assert_eq!(
        (hop.host.as_str(), hop.port, hop.credential),
        ("S.lan", 2222, Some(credential))
    );
    let config = hop.ssh_config().expect("saved hop");
    assert_eq!(config.login_name(), Some("jumper"));
    assert_eq!(
        (chain.destination().host.as_str(), chain.destination().port),
        ("A.lan", 2222)
    );
}

#[test]
fn the_hop_limit_still_holds_through_the_resolving_lookup() {
    let profiles = ProtocolProfileSet::new(&PolicyBaseline::default());
    let mut chain: Vec<Session> = (0..18).map(|n| ssh(&format!("s{n}"), None)).collect();
    for n in 0..16 {
        let next = via(&chain[n + 1]);
        *chain[n].protocol.proxy_mut().expect("network") = Some(next);
    }
    let sixteen = lookup(&chain.iter().collect::<Vec<_>>());
    let resolved = ProxyChain::resolve(chain[0].id, &ResolvingLookup::new(&sixteen, &profiles))
        .expect("sixteen hops");
    assert_eq!(resolved.hops().len(), MAX_CHAIN_HOPS);

    let next = via(&chain[17]);
    *chain[16].protocol.proxy_mut().expect("network") = Some(next);
    let seventeen = lookup(&chain.iter().collect::<Vec<_>>());
    let refused = ProxyChain::resolve(chain[0].id, &ResolvingLookup::new(&seventeen, &profiles));
    assert!(
        matches!(refused, Err(ChainError::TooManyHops { limit }) if limit == MAX_CHAIN_HOPS),
        "{refused:?}"
    );
}

#[test]
fn core_and_the_ssh_engine_share_the_hop_limit() {
    assert_eq!(
        transitus_core::profiles::protocol::MAX_CHAIN_HOPS,
        transitus_ssh::jump::MAX_CHAIN_HOPS
    );
}
