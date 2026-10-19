//! The port forwards of an SSH session. [`SessionForwards`] is what a session asks for;
//! [`ForwardDriver`] starts those forwards on every connection the session's [`ClientTap`]
//! publishes (the first connect and each reconnect) and stops them when that connection ends.
//!
//! The forwards live in a [`ForwardManager`] owned by the driver's task: the connection ending,
//! closing or being replaced drops the manager, which closes every listener and tunnelled
//! connection, and dropping the driver (the session tab's connection going away) aborts the
//! task. One forward failing (bad address, bound port, policy refusal, server refusal) is
//! reported on its own and the others still start. A SOCKS forward that asks for a
//! login reads it from its vault credential at each start, never prompting.

use std::fmt;
use std::sync::{Arc, Mutex, Weak};

use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use transitus_core::model::{CredentialRef, PortForwardSpec};
use transitus_ssh::client::SshClient;
use transitus_ssh::credentials::{CredentialError, CredentialProvider, VaultCredentials};
use transitus_ssh::forward::socks::SocksCredentials;
use transitus_ssh::forward::{ForwardKind, ForwardManager, ForwardPolicy, PortForward};
use transitus_vault::{EntryKind, Vault};

use super::spec::CredentialUsername;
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

/// Reads the login a SOCKS forward asks its clients for from the vault each time the forward
/// starts (the first connect and every reconnect). A locked vault is not unlocked here: nobody
/// is asked, so a reconnect stays unattended and the forward just does not start.
#[derive(Clone, Default)]
pub struct SocksLogins(Option<Arc<Mutex<Vault>>>);

impl fmt::Debug for SocksLogins {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("SocksLogins")
            .field(&self.0.is_some())
            .finish()
    }
}

impl SocksLogins {
    pub fn new(vault: Option<Arc<Mutex<Vault>>>) -> Self {
        Self(vault)
    }

    /// The user name and password of the vault password entry `credential`, or what is wrong
    /// with it in words for the status bar.
    async fn read(&self, credential: CredentialRef) -> Result<SocksCredentials, String> {
        let vault = self
            .0
            .clone()
            .ok_or_else(|| strings::SESSION_SOCKS_LOGIN_NO_VAULT.to_owned())?;
        let password = match VaultCredentials::new(vault.clone())
            .resolve(credential)
            .await
        {
            Ok(EntryKind::Password(password)) => password,
            Ok(_) => return Err(strings::SESSION_SOCKS_LOGIN_NOT_A_PASSWORD.to_owned()),
            Err(err) => return Err(strings::session_socks_login_unreadable(&err)),
        };
        let username = match CredentialUsername::read(Some(&*vault), Some(credential)) {
            CredentialUsername::Found(name) => name,
            CredentialUsername::Locked => {
                return Err(strings::session_socks_login_unreadable(
                    &CredentialError::Locked,
                ));
            }
            CredentialUsername::Absent => {
                return Err(strings::SESSION_SOCKS_LOGIN_NO_USERNAME.to_owned());
            }
        };
        SocksCredentials::new(username, password)
            .map_err(|_| strings::SESSION_SOCKS_LOGIN_LENGTH.to_owned())
    }
}

/// The forwards a session asks for, with the policy they run under, where their SOCKS logins
/// come from and the session's client.
#[derive(Clone, Debug)]
pub struct SessionForwards {
    pub tap: ClientTap,
    pub specs: Vec<PortForwardSpec>,
    pub policy: ForwardPolicy,
    pub logins: SocksLogins,
}

impl SessionForwards {
    /// Starts the driver; `guard` counts its task. Call inside the tokio runtime.
    pub fn spawn(self, guard: Option<LiveGuard>) -> (ForwardDriver, mpsc::Receiver<ForwardEvent>) {
        let (events, receiver) = mpsc::channel(EVENTS);
        let clients = self.tap.subscribe();
        let run = Run {
            specs: self.specs,
            policy: self.policy,
            logins: self.logins,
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
    logins: SocksLogins,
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
            if let Err(err) = self.add(&manager, spec).await {
                self.fail(spec, &err).await;
            }
        }
        let active = manager.list().into_iter().map(|active| active.kind);
        self.send(ForwardEvent::Active(active.collect())).await;
        Some(manager)
    }

    /// Starts `spec` on `manager`; its SOCKS login, when it asks for one, is read first.
    async fn add(&self, manager: &ForwardManager, spec: &PortForwardSpec) -> Result<(), String> {
        let login = match spec.socks_credential() {
            Some(credential) => Some(Arc::new(self.logins.read(credential).await?)),
            None => None,
        };
        let forward = PortForward::from_spec(spec, login).map_err(|err| err.to_string())?;
        manager
            .add(forward)
            .await
            .map(drop)
            .map_err(|err| err.to_string())
    }

    async fn fail(&self, spec: &PortForwardSpec, error: &str) {
        let forward = strings::session_forward_spec(spec);
        tracing::warn!(%forward, %error, "port forward did not start");
        self.send(ForwardEvent::Failed {
            forward,
            error: error.to_owned(),
        })
        .await;
    }

    async fn send(&self, event: ForwardEvent) {
        // The session may be gone already; its driver is being dropped then.
        let _ = self.events.send(event).await;
    }
}
