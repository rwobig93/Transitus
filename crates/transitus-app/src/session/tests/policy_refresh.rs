//! A policy or host key choice saved in Settings reaches the sessions that start afterwards, new
//! tabs and reconnects alike, with no restart; a tab that is connected keeps what it has.

use transitus_core::model::{ProtocolConfig, Session, SshAuthMethod, SshSessionConfig};
use transitus_core::settings::EffectiveSettings;
use transitus_core::storage::TypedStore;
use transitus_ssh::profile::LEGACY_NETWORK_GEAR_PROFILE_ID;

use super::{
    BarAction, ConnectSpec, ConnectionState, Harness, Recording, RecordingTransport, SSH_PASSWORD,
    SshServer, TabId, bar, close_tab, connect, is_connected, saved, spec_with_profile, state,
    states_until,
};
use crate::session_lock::VaultSlot;

/// A harness whose registry connects through `open_system`, as the app does, with the host key
/// prompt and the SSH password answered.
fn live_harness() -> Harness {
    let mut h = Harness::new(Recording(RecordingTransport::new()));
    h.sessions
        .open_system(h.dir.path(), &h.effective, VaultSlot::default(), None);
    let hub = h.sessions.hub_rx.take().expect("the prompt hub");
    h.answering(hub, Some(SSH_PASSWORD))
}

fn legacy_spec(server: &SshServer) -> ConnectSpec {
    spec_with_profile(server.addr.port(), Some(LEGACY_NETWORK_GEAR_PROFILE_ID))
}

/// A saved legacy-profile session of `server`, connected in a new tab: a reconnect reads it from
/// the store, where a session the store lacks would first show a notice.
fn connect_stored(h: &mut Harness, server: &SshServer) -> TabId {
    let config = ProtocolConfig::Ssh(SshSessionConfig {
        host: "127.0.0.1".into(),
        port: Some(server.addr.port()),
        auth_method: Some(SshAuthMethod::Password),
        algorithm_profile: Some(LEGACY_NETWORK_GEAR_PROFILE_ID),
        username: Some("alice".into()),
        ..SshSessionConfig::default()
    });
    let session = saved("router", config);
    TypedStore::<Session>::open(h.dir.path(), 5)
        .expect("store")
        .save(&session)
        .expect("save");
    let _ = h
        .sessions
        .connect_saved(session.id, &h.effective, &h.locked, &mut h.windows);
    h.sessions.tabs().last().expect("a session tab opened")
}

/// Saves `edit` as the user's settings would be after the Settings window applied them.
fn refresh(h: &mut Harness, edit: impl FnOnce(&mut EffectiveSettings)) -> bool {
    edit(&mut h.effective);
    h.sessions.refresh_policy(&h.effective)
}

/// Why the tab went down, once it did.
async fn refused(h: &mut Harness, tab: TabId) -> String {
    states_until(h, tab, |state| {
        matches!(state, ConnectionState::Disconnected(_))
    })
    .await;
    let ConnectionState::Disconnected(reason) = state(h, tab) else {
        unreachable!("disconnected");
    };
    reason.text()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_legacy_ban_saved_later_refuses_new_tabs_and_reconnects_but_not_the_open_tab() {
    let server = SshServer::start().await;
    let mut h = live_harness();
    let open = connect_stored(&mut h, &server);
    states_until(&mut h, open, is_connected).await;

    assert!(refresh(&mut h, |effective| {
        effective.ssh_algorithm_policy.forbid_legacy = true;
    }));

    assert!(is_connected(&state(&h, open)), "the open tab is untouched");
    let fresh = connect(&mut h, legacy_spec(&server));
    let reason = refused(&mut h, fresh).await;
    assert!(reason.contains("forbids legacy SSH algorithms"), "{reason}");

    bar(&mut h, open, BarAction::Disconnect);
    bar(&mut h, open, BarAction::Reconnect);
    let reason = refused(&mut h, open).await;
    assert!(
        reason.contains("forbids legacy SSH algorithms"),
        "the reconnect uses the new rule: {reason}"
    );

    let modern = connect(&mut h, spec_with_profile(server.addr.port(), None));
    states_until(&mut h, modern, is_connected).await;
    close_tab(&mut h, modern);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lifting_the_ban_applies_to_the_next_connect_too() {
    let server = SshServer::start().await;
    let mut h = live_harness();
    refresh(&mut h, |effective| {
        effective.ssh_algorithm_policy.forbid_legacy = true;
    });
    let banned = connect(&mut h, legacy_spec(&server));
    refused(&mut h, banned).await;

    assert!(refresh(&mut h, |effective| {
        effective.ssh_algorithm_policy.forbid_legacy = false;
    }));

    let allowed = connect(&mut h, legacy_spec(&server));
    states_until(&mut h, allowed, is_connected).await;
    close_tab(&mut h, allowed);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn turning_trust_on_first_use_off_refuses_the_next_unknown_host() {
    let server = SshServer::start().await;
    let mut h = live_harness();
    let spec = || spec_with_profile(server.addr.port(), None);

    assert!(refresh(&mut h, |effective| {
        effective.ssh_host_key_user.tofu = Some(false);
    }));
    let tab = connect(&mut h, spec());
    let reason = refused(&mut h, tab).await;
    assert!(
        reason.contains("the global setting Confirm new hosts does not allow new hosts"),
        "{reason}"
    );

    assert!(refresh(&mut h, |effective| {
        effective.ssh_host_key_user.tofu = None;
    }));
    let tab = connect(&mut h, spec());
    states_until(&mut h, tab, is_connected).await;
    close_tab(&mut h, tab);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_key_revoked_in_a_policy_known_hosts_file_refuses_new_tabs_until_the_file_is_dropped() {
    let server = SshServer::start().await;
    let mut h = live_harness();
    let spec = || spec_with_profile(server.addr.port(), None);
    let revoked = h.dir.path().join("revoked_known_hosts");
    let key = transitus_ssh::known_hosts::format_key(server.host_key.key_data()).expect("key");
    std::fs::write(&revoked, format!("@revoked * {key}\n")).expect("write");

    assert!(refresh(&mut h, |effective| {
        effective.ssh_known_hosts_files = vec![revoked.clone()];
    }));
    assert!(!refresh(&mut h, |_| {}), "the same files again");
    let tab = connect(&mut h, spec());
    let reason = refused(&mut h, tab).await;
    assert!(reason.contains("revoked"), "{reason}");

    assert!(refresh(&mut h, |effective| {
        effective.ssh_known_hosts_files.clear();
    }));
    let tab = connect(&mut h, spec());
    states_until(&mut h, tab, is_connected).await;
    close_tab(&mut h, tab);
}

#[test]
fn the_host_key_and_changed_key_choices_reach_the_shared_verifier() {
    let mut h = live_harness();
    let verifier = h.sessions.verifier.clone().expect("verifier");
    assert!(!verifier.policy().strict_kex_required);
    assert!(!verifier.forbids_changed_key_override());
    assert!(!verifier.requires_ca_certificate());

    assert!(refresh(&mut h, |effective| {
        effective.ssh_host_key_user.strict_kex_required = Some(true);
        effective.forbid_changed_identity_update = true;
    }));
    assert!(refresh(&mut h, |effective| {
        effective.ssh_ca_hosts_require_certificate = true;
    }));

    let after = h.sessions.verifier.clone().expect("verifier");
    assert!(std::sync::Arc::ptr_eq(&verifier, &after), "the same one");
    assert!(after.policy().strict_kex_required);
    assert!(after.forbids_changed_key_override());
    assert!(after.requires_ca_certificate());
}

#[test]
fn saving_unchanged_values_changes_and_rebuilds_nothing() {
    let mut h = live_harness();
    let verifier = h.sessions.verifier.clone().expect("verifier");

    assert!(!refresh(&mut h, |_| {}), "nothing differs");
    assert!(refresh(&mut h, |effective| {
        effective.ssh_algorithm_policy.forbid_legacy = true;
    }));
    assert!(
        !refresh(&mut h, |_| {}),
        "the same values again change nothing"
    );

    assert!(std::sync::Arc::ptr_eq(
        &verifier,
        h.sessions.verifier.as_ref().expect("verifier")
    ));
    assert!(
        h.sessions
            .live_policy
            .as_ref()
            .expect("cells")
            .rules
            .get()
            .profiles
            .forbid_legacy
    );
}

#[test]
fn a_registry_that_cannot_connect_yet_ignores_a_refresh() {
    let mut h = Harness::new(Recording(RecordingTransport::new()));
    assert!(!h.sessions.refresh_policy(&h.effective));
}
