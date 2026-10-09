//! The port forwards of an SSH session. [`SessionForwards`] is what a session asks for;
//! [`ForwardDriver`] starts those forwards on every connection the session's [`ClientTap`]
//! publishes (the first connect and each reconnect) and stops them when that connection ends.
//!
//! The forwards live in a [`ForwardManager`] owned by the driver's task: the connection ending,
//! closing or being replaced drops the manager, which closes every listener and tunnelled
//! connection, and dropping the driver (the session tab's connection going away) aborts the
//! task. One forward failing (bad address, bound port, policy refusal, server refusal) is
//! reported on its own and the others still start.

use std::sync::{Arc, Weak};

use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use transitus_core::model::PortForwardSpec;
use transitus_ssh::client::SshClient;
use transitus_ssh::forward::{
    ForwardError, ForwardKind, ForwardManager, ForwardPolicy, PortForward,
};

use super::transports::ClientTap;
use crate::strings;
use crate::workspace::LiveGuard;

/// Events queued between the driver and the UI; a session has at most a few dozen forwards.
const EVENTS: usize = 64;

/// What the driver reports to the session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ForwardEvent {
    /// The forwards running now with the ports they got, oldest first; empty once the
    /// connection ended.
    Active(Vec<ForwardKind>),
    /// A forward of the session did not start: its description and why.
    Failed { forward: String, error: String },
}

/// The forwards a session asks for, with the policy they run under and the session's client.
#[derive(Clone, Debug)]
pub struct SessionForwards {
    pub tap: ClientTap,
    pub specs: Vec<PortForwardSpec>,
    pub policy: ForwardPolicy,
}

impl SessionForwards {
    /// Starts the driver; `guard` counts its task. Call inside the tokio runtime.
    pub fn spawn(self, guard: Option<LiveGuard>) -> (ForwardDriver, mpsc::Receiver<ForwardEvent>) {
        let (events, receiver) = mpsc::channel(EVENTS);
        let clients = self.tap.subscribe();
        let run = Run {
            specs: self.specs,
            policy: self.policy,
            events,
        };
        let task = tokio::spawn(async move {
            let _guard = guard;
            run.run(clients).await;
        });
        (ForwardDriver(task), receiver)
    }
}

/// The running driver of one session connection; dropping it stops every forward.
#[derive(Debug)]
pub struct ForwardDriver(JoinHandle<()>);

impl Drop for ForwardDriver {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct Run {
    specs: Vec<PortForwardSpec>,
    policy: ForwardPolicy,
    events: mpsc::Sender<ForwardEvent>,
}

impl Run {
    async fn run(self, mut clients: watch::Receiver<Weak<SshClient>>) {
        loop {
            let client = clients.borrow_and_update().upgrade();
            let replaced = match client {
                Some(client) => match self.serve(&client, &mut clients).await {
                    Some(replaced) => replaced,
                    None => return,
                },
                None => false,
            };
            // A connection that ended on its own stays in the tap until the next connect.
            if !replaced && clients.changed().await.is_err() {
                return;
            }
        }
    }

    /// Runs the forwards on `client` until it ends (`Some(false)`), the tap names another
    /// connection (`Some(true)`) or the tap is gone (`None`).
    async fn serve(
        &self,
        client: &Arc<SshClient>,
        clients: &mut watch::Receiver<Weak<SshClient>>,
    ) -> Option<bool> {
        let manager = self.start(client).await;
        let outcome = tokio::select! {
            changed = clients.changed() => changed.is_ok().then_some(true),
            _ = client.closed() => Some(false),
        };
        drop(manager);
        self.send(ForwardEvent::Active(Vec::new())).await;
        outcome
    }

    async fn start(&self, client: &SshClient) -> Option<ForwardManager> {
        let manager = match ForwardManager::with_policy(client, self.policy) {
            Ok(manager) => manager,
            Err(err) => {
                tracing::debug!(error = %err, "port forwards not started");
                return None;
            }
        };
        for spec in &self.specs {
            let added = match PortForward::from_spec(spec, None) {
                Ok(forward) => manager.add(forward).await.map(drop),
                Err(err) => Err(err),
            };
            if let Err(err) = added {
                self.fail(spec, &err).await;
            }
        }
        let active = manager.list().into_iter().map(|active| active.kind);
        self.send(ForwardEvent::Active(active.collect())).await;
        Some(manager)
    }

    async fn fail(&self, spec: &PortForwardSpec, err: &ForwardError) {
        let forward = strings::session_forward_spec(spec);
        tracing::warn!(%forward, error = %err, "port forward did not start");
        self.send(ForwardEvent::Failed {
            forward,
            error: err.to_string(),
        })
        .await;
    }

    async fn send(&self, event: ForwardEvent) {
        // The session may be gone already; its driver is being dropped then.
        let _ = self.events.send(event).await;
    }
}
