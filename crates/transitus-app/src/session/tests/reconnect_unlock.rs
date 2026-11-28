//! An SSH reconnect against a locked vault asks to unlock it before any password prompt, from
//! the status bar and from the registry call the tab menu, the chord and Enter in a down
//! terminal reach. A Skip goes on to the password prompt, and asks again only once the skip
//! cool-down has passed. Each reconnect reads the credential again, so one edited after a
//! refusal signs in.

use std::sync::Arc;
use std::time::{Duration, Instant};

use transitus_serial::fake::FakeBackend;
use transitus_ssh::verifier::{HostKeyVerifier, PinnedHostKeys};

use super::{
    AlgorithmRules, BarAction, ConnectionState, DisconnectReason, Harness, Message, PromptHub,
    SSH_PASSWORD, SshServer, TabId, Target, connect, ssh_spec, state, states_until, system_with,
};
use crate::session::test_support::LockedLogin;
use crate::session_lock::SKIP_COOLDOWN;

/// How a manual reconnect reaches the registry.
#[derive(Clone, Copy, Debug)]
enum Trigger {
    /// The status bar button.
    Bar,
    /// The registry call behind the tab menu, the chord and Enter in a down terminal.
    Call,
}

const TRIGGERS: [Trigger; 2] = [Trigger::Bar, Trigger::Call];

struct Rig {
    h: Harness,
    login: LockedLogin,
    tab: TabId,
    _server: SshServer,
}

impl Rig {
    /// A saved-credential SSH tab connected once (the vault unlocked for it), then ended by the
    /// user, with the vault locked again.
    async fn disconnected() -> Self {
        let server = SshServer::start().await;
        let login = LockedLogin::new(None, SSH_PASSWORD);
        let (hub, rx) = PromptHub::new();
        let verifier: Arc<dyn HostKeyVerifier> =
            Arc::new(PinnedHostKeys::new(Some(server.host_key.clone())));
        let mut connector =
            system_with(verifier, hub, FakeBackend::new(), AlgorithmRules::default());
        connector.env.auth.vault = login.slot();
        connector.env.auth.unlock = Some(login.hub.clone());
        let mut h = Harness::new(connector).answering(rx, Some(SSH_PASSWORD));
        let mut spec = ssh_spec(&server);
        if let Target::Ssh(ssh) = &mut spec.target {
            ssh.credential = Some(login.id);
        }
        let tab = connect(&mut h, spec);
        let mut rig = Self {
            h,
            login,
            tab,
            _server: server,
        };
        rig.login.request().await;
        rig.login.answer_at(true, Instant::now());
        rig.connected().await;
        assert_eq!(rig.h.prompts_answered, 0, "the stored password signed in");
        rig.end().await;
        rig
    }

    async fn connected(&mut self) {
        states_until(&mut self.h, self.tab, ConnectionState::is_connected).await;
    }

    /// Ends the connection as the user and locks the vault again.
    async fn end(&mut self) {
        self.h.sessions.disconnect(self.tab);
        states_until(&mut self.h, self.tab, ConnectionState::is_disconnected).await;
        self.login.lock();
    }

    fn reconnect(&mut self, trigger: Trigger) {
        match trigger {
            Trigger::Bar => {
                let _ = self.h.sessions.update(
                    Message::Bar(self.tab, BarAction::Reconnect),
                    &self.h.effective,
                    &self.h.locked,
                    &mut self.h.windows,
                );
            }
            Trigger::Call => {
                let _ = self.h.sessions.reconnect(
                    self.tab,
                    &self.h.effective,
                    &self.h.locked,
                    &mut self.h.windows,
                );
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_ssh_reconnect_asks_to_unlock_and_the_stored_password_signs_in() {
    for trigger in TRIGGERS {
        let mut rig = Rig::disconnected().await;

        rig.reconnect(trigger);
        rig.login.request().await;
        assert_eq!(rig.h.prompts_answered, 0, "{trigger:?}: unlock first");
        rig.login.answer_at(true, Instant::now());
        rig.connected().await;

        assert_eq!(
            rig.h.prompts_answered, 0,
            "{trigger:?}: no password prompt after unlocking"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn skipping_the_unlock_of_an_ssh_reconnect_goes_on_to_one_password_prompt() {
    for trigger in TRIGGERS {
        let mut rig = Rig::disconnected().await;

        rig.reconnect(trigger);
        rig.login.request().await;
        rig.login.answer_at(false, Instant::now());
        rig.connected().await;

        assert_eq!(
            rig.h.prompts_answered, 1,
            "{trigger:?}: Skip asks for the password"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_ssh_reconnect_signs_in_with_the_credential_as_edited_after_a_refusal() {
    let server = SshServer::start().await;
    let mut login = LockedLogin::new(None, "not the password");
    let (hub, rx) = PromptHub::new();
    let verifier: Arc<dyn HostKeyVerifier> =
        Arc::new(PinnedHostKeys::new(Some(server.host_key.clone())));
    let mut connector = system_with(verifier, hub, FakeBackend::new(), AlgorithmRules::default());
    connector.env.auth.vault = login.slot();
    connector.env.auth.unlock = Some(login.hub.clone());
    // Nobody types a password: the refused stored one ends the connect.
    let mut h = Harness::new(connector).answering(rx, None);
    let mut spec = ssh_spec(&server);
    if let Target::Ssh(ssh) = &mut spec.target {
        ssh.credential = Some(login.id);
    }
    let tab = connect(&mut h, spec);
    login.request().await;
    login.answer_at(true, Instant::now());
    states_until(&mut h, tab, ConnectionState::is_disconnected).await;
    assert!(
        matches!(
            state(&h, tab),
            ConnectionState::Disconnected(DisconnectReason::AuthFailed { .. })
        ),
        "the server refused the stored password: {:?}",
        state(&h, tab)
    );
    let asked = h.auth_asked.len();

    login.store(None, SSH_PASSWORD);
    let _ = h
        .sessions
        .reconnect(tab, &h.effective, &h.locked, &mut h.windows);
    states_until(&mut h, tab, ConnectionState::is_connected).await;

    assert_eq!(
        h.auth_asked.len(),
        asked,
        "the edited password signed in without a prompt"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_ssh_reconnect_asks_again_only_after_the_skip_cool_down() {
    let mut rig = Rig::disconnected().await;
    let long_ago = Instant::now()
        .checked_sub(SKIP_COOLDOWN + Duration::from_secs(1))
        .expect("a clock past the cool-down");

    rig.reconnect(Trigger::Bar);
    rig.login.request().await;
    rig.login.answer_at(false, long_ago);
    rig.connected().await;
    assert_eq!(rig.h.prompts_answered, 1);

    rig.end().await;
    rig.reconnect(Trigger::Bar);
    rig.login.request().await;
    rig.login.answer_at(false, Instant::now());
    rig.connected().await;
    assert_eq!(rig.h.prompts_answered, 2, "a skip older than the cool-down");

    rig.end().await;
    rig.reconnect(Trigger::Call);
    rig.connected().await;
    assert_eq!(rig.h.prompts_answered, 3, "straight to the password prompt");
    assert!(!rig.login.has_request(), "a fresh skip is not asked again");
}
