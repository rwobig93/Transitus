//! A policy change that forbids something an open SSH tab still has warns that tab, and only
//! that tab, without disconnecting it; a reconnect resolves the policy again and drops the
//! warning.

use transitus_core::model::SshSessionOptions;
use transitus_core::settings::Tightened;
use transitus_serial::fake::FakeBackend;
use transitus_ssh::forward::ForwardKind;

use super::forward_policy::{connected, forwarding, harness, local, spec_with, warnings};
use super::{
    BarAction, Harness, SshServer, TabId, Warning, bar, close_tab, is_connected, state,
    states_until, system_harness,
};
use crate::strings;

fn warned(h: &Harness, tab: TabId, gate: Tightened) -> bool {
    warnings(h, tab).contains(&Warning::PolicyTightened(gate))
}

fn any_warned(h: &Harness, tab: TabId) -> bool {
    warnings(h, tab)
        .iter()
        .any(|warning| matches!(warning, Warning::PolicyTightened(_)))
}

fn forwards(h: &Harness, tab: TabId) -> Vec<ForwardKind> {
    h.sessions
        .status(tab)
        .map(|status| status.forwards().to_vec())
        .unwrap_or_default()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tab_with_a_forward_is_warned_when_forwarding_is_forbidden_and_a_reconnect_clears_it() {
    let server = SshServer::start().await;
    let options = forwarding(vec![local("127.0.0.1", 0, false)]);
    let mut h = system_harness(Some(&server), FakeBackend::new());
    let with = connected(&mut h, spec_with(&server, options)).await;
    let without = connected(&mut h, spec_with(&server, SshSessionOptions::default())).await;
    h.pump_until(|h| forwards(h, with).len() == 1).await;

    h.sessions
        .policy_tightened(&[Tightened::SshPortForwarding], &h.effective);

    assert!(warned(&h, with, Tightened::SshPortForwarding));
    assert!(!any_warned(&h, without), "{:?}", warnings(&h, without));
    for tab in [with, without] {
        assert!(is_connected(&state(&h, tab)), "no tab is disconnected");
    }
    assert!(
        Warning::PolicyTightened(Tightened::SshPortForwarding)
            .text()
            .contains(&strings::policy_tightened(Tightened::SshPortForwarding)),
    );

    h.sessions
        .policy_tightened(&[Tightened::SshPortForwarding], &h.effective);
    assert_eq!(
        warnings(&h, with)
            .iter()
            .filter(|warning| matches!(warning, Warning::PolicyTightened(_)))
            .count(),
        1,
        "once"
    );

    bar(&mut h, with, BarAction::Disconnect);
    bar(&mut h, with, BarAction::Reconnect);
    states_until(&mut h, with, is_connected).await;
    assert!(!any_warned(&h, with), "{:?}", warnings(&h, with));
    close_tab(&mut h, with);
    close_tab(&mut h, without);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_gate_warns_only_the_tabs_that_use_its_feature() {
    let server = SshServer::start().await;
    let agent = SshSessionOptions {
        agent_forwarding: Some(true),
        ..SshSessionOptions::default()
    };
    let mut h = harness(&server, Default::default());
    let with_agent = connected(&mut h, spec_with(&server, agent)).await;
    let plain = connected(&mut h, spec_with(&server, SshSessionOptions::default())).await;

    h.sessions.policy_tightened(
        &[Tightened::SshX11Forwarding, Tightened::SshLegacyAlgorithms],
        &h.effective,
    );
    assert!(!any_warned(&h, with_agent), "it uses neither");
    assert!(!any_warned(&h, plain));

    h.sessions
        .policy_tightened(&[Tightened::SshAgentForwarding], &h.effective);
    assert!(warned(&h, with_agent, Tightened::SshAgentForwarding));
    assert!(!any_warned(&h, plain));

    h.sessions.policy_tightened(&[], &h.effective);
    assert!(is_connected(&state(&h, with_agent)));
    close_tab(&mut h, with_agent);
    close_tab(&mut h, plain);
}
