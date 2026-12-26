//! A Telnet connect signs in with the credential chosen for it: the server's login and password
//! prompts are answered from the terminal stream, and the cleartext is confirmed first unless
//! the profile allows it.

use transitus_serial::fake::FakeBackend;
use transitus_ssh::verifier::{HostKeyVerifier, PinnedHostKeys};
use zeroize::Zeroizing;

use std::sync::Arc;
use std::time::Duration;

use super::{
    ConnectionState, Harness, TelnetServer, bounded, close_tab, connect, is_connected, state,
    states_until, system, system_harness, telnet_spec, wait_for_screen,
};
use crate::session::prompt::{EnteredCredential, PromptHub};
use crate::session::spec::OneTimeLogin;
use crate::strings;
use crate::workspace::SessionOverlay;

fn chosen() -> OneTimeLogin {
    OneTimeLogin {
        credential: Some(EnteredCredential::Password {
            username: "alice".into(),
            password: Zeroizing::new("s3cret".into()),
        }),
        transient: false,
        unsaved: None,
        source: None,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_confirmed_credential_answers_the_login_prompt_of_the_server() {
    let server = TelnetServer::start().await;
    let mut h = system_harness(None, FakeBackend::new());

    let tab = connect(&mut h, telnet_spec(&server).with_one_time(chosen()));
    states_until(&mut h, tab, is_connected).await;

    // The server echoes what it is sent, so the user name shows after its prompt.
    wait_for_screen(&mut h, tab, "router login: alice").await;
    assert_eq!(
        h.prompts_answered, 1,
        "the cleartext was confirmed once for the connect"
    );
    close_tab(&mut h, tab);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_confirmation_connects_nothing() {
    let server = TelnetServer::start().await;
    let (hub, rx) = PromptHub::new();
    let verifier: Arc<dyn HostKeyVerifier> = Arc::new(PinnedHostKeys::new(None));
    let mut h = Harness::new(system(verifier, hub, FakeBackend::new())).answering(rx, None);

    let tab = connect(&mut h, telnet_spec(&server).with_one_time(chosen()));
    bounded(async {
        while !state(&h, tab).is_disconnected() {
            h.pump();
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;

    let Some(SessionOverlay::Failed(report)) = h.sessions.tab_overlay(tab) else {
        panic!("the failure panel");
    };
    assert!(
        report.detail.contains(strings::TELNET_SIGN_IN_DECLINED),
        "{report:?}"
    );
    assert!(matches!(state(&h, tab), ConnectionState::Disconnected(_)));
    close_tab(&mut h, tab);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_a_chosen_credential_nothing_is_asked_or_sent() {
    let server = TelnetServer::start().await;
    let mut h = system_harness(None, FakeBackend::new());

    let tab = connect(&mut h, telnet_spec(&server));
    states_until(&mut h, tab, is_connected).await;

    wait_for_screen(&mut h, tab, "router login:").await;
    assert_eq!(h.prompts_answered, 0);
    assert!(!super::screen(&mut h, tab).contains("alice"));
    close_tab(&mut h, tab);
}
