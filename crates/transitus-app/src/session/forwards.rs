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
//!
//! While a connection is up, [`ForwardControl`] adds and removes forwards through the same task
//! and so under the same policy and login rules. Such a change lasts for that connection only.

use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};

use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use transitus_core::model::{CredentialRef, PortForwardSpec};
use transitus_ssh::client::SshClient;
use transitus_ssh::credentials::CredentialError;
use transitus_ssh::forward::socks::SocksCredentials;
use transitus_ssh::forward::{
    ActiveForward, ForwardId, ForwardKind, ForwardManager, ForwardPolicy, PortForward,
};
use transitus_vault::{EntryKind, Vault, VaultEntry};

use super::transports::ClientTap;
use crate::session_lock::{ExternalSources, Reader};
use crate::strings;
use crate::workspace::LiveGuard;

/// Events queued between the driver and the UI; a session has at most a few dozen forwards.
const EVENTS: usize = 64;

/// Commands waiting for the driver; more than a person or a script sends at once.
const COMMANDS: usize = 16;

/// The most forwards one session may carry, saved and added while connected together.
pub const MAX_FORWARDS: usize = 32;

/// Identifies one forward of a session for as long as the session lives. Unlike the manager's
/// own ids it is not reused by the next connection, so a stale key never names another forward.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ForwardKey(u64);

impl ForwardKey {
    /// The key as the number the panel and scripts carry.
    pub fn get(self) -> u64 {
        self.0
    }

    pub fn from_number(number: u64) -> Self {
        Self(number)
    }
}

impl fmt::Display for ForwardKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "fwd-{}", self.0)
    }
}

/// A forward that is running, with the ports it got.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActiveForwardInfo {
    pub key: ForwardKey,
    pub kind: ForwardKind,
}

/// What the driver reports to the session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ForwardEvent {
    /// The forwards running now with the ports they got, oldest first; empty once the
    /// connection ended.
    Active(Vec<ForwardKind>),
    /// A forward was added to the running connection on request.
    Added(ActiveForwardInfo),
    /// A forward of the running connection was stopped on request.
    Removed(ForwardKey),
    /// A forward of the session did not start: its description and why.
    Failed { forward: String, error: String },
}

/// The answer to a command, delivered once the driver has dealt with it.
pub type ForwardReply<T> = oneshot::Receiver<Result<T, String>>;

enum Command {
    Add(
        PortForwardSpec,
        oneshot::Sender<Result<ActiveForwardInfo, String>>,
    ),
    Remove(ForwardKey, oneshot::Sender<Result<(), String>>),
}

impl Command {
    /// Answers the command with `error` instead of running it.
    fn refuse(self, error: &str) {
        let error = error.to_owned();
        // The asker may have stopped waiting.
        match self {
            Self::Add(_, reply) => drop(reply.send(Err(error))),
            Self::Remove(_, reply) => drop(reply.send(Err(error))),
        }
    }
}

#[derive(Debug, Default)]
struct Shared {
    active: Mutex<Vec<ActiveForwardInfo>>,
}

impl Shared {
    fn set(&self, active: Vec<ActiveForwardInfo>) {
        *self.active.lock().unwrap_or_else(|e| e.into_inner()) = active;
    }
}

/// Adds and removes forwards on the running connection of a session. A change lasts until the
/// connection ends: the next connection starts the saved forwards again.
#[derive(Clone, Debug)]
pub struct ForwardControl {
    commands: mpsc::Sender<Command>,
    shared: Arc<Shared>,
}

impl ForwardControl {
    /// Asks for `spec` to be started; the reply says what listens or why nothing does. Fails at
    /// once for a spec that cannot be used and when the driver cannot take the command.
    pub fn add(&self, spec: PortForwardSpec) -> Result<ForwardReply<ActiveForwardInfo>, String> {
        spec.validate().map_err(|err| err.to_string())?;
        let (reply, answer) = oneshot::channel();
        self.send(Command::Add(spec, reply))?;
        Ok(answer)
    }

    /// Asks for the forward `key` to be stopped.
    pub fn remove(&self, key: ForwardKey) -> Result<ForwardReply<()>, String> {
        let (reply, answer) = oneshot::channel();
        self.send(Command::Remove(key, reply))?;
        Ok(answer)
    }

    /// The forwards running now, oldest first; empty while not connected.
    pub fn snapshot(&self) -> Vec<ActiveForwardInfo> {
        self.shared
            .active
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn send(&self, command: Command) -> Result<(), String> {
        self.commands.try_send(command).map_err(|err| match err {
            mpsc::error::TrySendError::Full(_) => strings::SESSION_FORWARD_BUSY.to_owned(),
            mpsc::error::TrySendError::Closed(_) => {
                strings::SESSION_FORWARD_NOT_CONNECTED.to_owned()
            }
        })
    }
}

/// Reads the login a SOCKS forward asks its clients for from the vault each time the forward
/// starts (the first connect and every reconnect). A locked vault or credential source is not
/// unlocked by asking here: nobody is asked, so a reconnect stays unattended and the forward
/// just does not start. A source that unlocks from its vault entry does so as for any
/// unattended reader.
#[derive(Clone, Default)]
pub struct SocksLogins {
    vault: Option<Arc<Mutex<Vault>>>,
    sources: ExternalSources,
    vault_unopened: bool,
}

impl fmt::Debug for SocksLogins {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("SocksLogins")
            .field(&self.vault.is_some())
            .finish()
    }
}

impl SocksLogins {
    pub fn new(vault: Option<Arc<Mutex<Vault>>>) -> Self {
        Self {
            vault,
            sources: ExternalSources::default(),
            vault_unopened: false,
        }
    }

    /// Says that there is no `vault` because it could not be opened.
    pub fn with_vault_unopened(mut self, unopened: bool) -> Self {
        self.vault_unopened = unopened;
        self
    }

    /// Reads link entries by the app's `sources` rules.
    pub fn with_sources(mut self, sources: ExternalSources) -> Self {
        self.sources = sources;
        self
    }

    /// The user name and password of the vault password entry `credential`, or what is wrong
    /// with it in words for the status bar.
    async fn read(&self, credential: CredentialRef) -> Result<SocksCredentials, String> {
        let vault = self.vault.clone().ok_or_else(|| {
            if self.vault_unopened {
                strings::SESSION_SOCKS_LOGIN_VAULT_UNOPENED.to_owned()
            } else {
                strings::SESSION_SOCKS_LOGIN_NO_VAULT.to_owned()
            }
        })?;
        let VaultEntry { kind, username, .. } = self
            .sources
            .read_off_thread(vault, credential, Reader::Unattended)
            .await
            .map_err(|err| strings::session_socks_login_unreadable(&CredentialError::from(err)))?
            .into_value();
        let EntryKind::Password(password) = kind else {
            return Err(strings::SESSION_SOCKS_LOGIN_NOT_A_PASSWORD.to_owned());
        };
        let username = username
            .map(|name| name.expose_secret().clone())
            .filter(|name| !name.trim().is_empty())
            .ok_or_else(|| strings::SESSION_SOCKS_LOGIN_NO_USERNAME.to_owned())?;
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
        let (commands, command_receiver) = mpsc::channel(COMMANDS);
        let clients = self.tap.subscribe();
        let shared = Arc::new(Shared::default());
        let run = Run {
            specs: self.specs,
            policy: self.policy,
            logins: self.logins,
            events,
            shared: shared.clone(),
            next_key: AtomicU64::new(1),
        };
        let task = tokio::spawn(async move {
            let _guard = guard;
            run.run(clients, command_receiver).await;
        });
        let control = ForwardControl { commands, shared };
        (ForwardDriver { task, control }, receiver)
    }
}

/// The running driver of one session connection; dropping it stops every forward.
#[derive(Debug)]
pub struct ForwardDriver {
    task: JoinHandle<()>,
    control: ForwardControl,
}

impl ForwardDriver {
    pub fn control(&self) -> &ForwardControl {
        &self.control
    }
}

impl Drop for ForwardDriver {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// The forwards of the connection being served, with the keys they are known by.
struct Connection {
    manager: ForwardManager,
    keys: Vec<(ForwardKey, ForwardId)>,
}

impl Connection {
    fn id_of(&self, key: ForwardKey) -> Option<ForwardId> {
        self.keys
            .iter()
            .find_map(|(known, id)| (*known == key).then_some(*id))
    }

    /// The running forwards with their keys, oldest first.
    fn active(&self) -> Vec<ActiveForwardInfo> {
        let running = self.manager.list();
        self.keys
            .iter()
            .filter_map(|(key, id)| {
                let forward = running.iter().find(|forward| forward.id == *id)?;
                Some(ActiveForwardInfo {
                    key: *key,
                    kind: forward.kind.clone(),
                })
            })
            .collect()
    }
}

struct Run {
    specs: Vec<PortForwardSpec>,
    policy: ForwardPolicy,
    logins: SocksLogins,
    events: mpsc::Sender<ForwardEvent>,
    shared: Arc<Shared>,
    next_key: AtomicU64,
}

/// The next command, or never once nobody can send one any more.
async fn next_command(commands: &mut mpsc::Receiver<Command>) -> Command {
    match commands.recv().await {
        Some(command) => command,
        None => std::future::pending().await,
    }
}

impl Run {
    async fn run(
        self,
        mut clients: watch::Receiver<Weak<SshClient>>,
        mut commands: mpsc::Receiver<Command>,
    ) {
        loop {
            let client = clients.borrow_and_update().upgrade();
            let replaced = match client {
                Some(client) => match self.serve(&client, &mut clients, &mut commands).await {
                    Some(replaced) => replaced,
                    None => return,
                },
                None => false,
            };
            // A connection that ended on its own stays in the tap until the next connect.
            if !replaced {
                loop {
                    tokio::select! {
                        changed = clients.changed() => {
                            if changed.is_err() {
                                return;
                            }
                            break;
                        }
                        command = next_command(&mut commands) => {
                            command.refuse(strings::SESSION_FORWARD_NOT_CONNECTED);
                        }
                    }
                }
            }
        }
    }

    /// Runs the forwards on `client` until it ends (`Some(false)`), the tap names another
    /// connection (`Some(true)`) or the tap is gone (`None`).
    async fn serve(
        &self,
        client: &Arc<SshClient>,
        clients: &mut watch::Receiver<Weak<SshClient>>,
        commands: &mut mpsc::Receiver<Command>,
    ) -> Option<bool> {
        let mut connection = self.start(client).await;
        let outcome = loop {
            tokio::select! {
                changed = clients.changed() => break changed.is_ok().then_some(true),
                _ = client.closed() => break Some(false),
                command = next_command(commands) => match connection.as_mut() {
                    Some(connection) => self.handle(command, connection).await,
                    None => command.refuse(strings::SESSION_FORWARD_NOT_CONNECTED),
                },
            }
        };
        drop(connection);
        self.shared.set(Vec::new());
        // A command that came in as the connection ended must not run on the next one.
        while let Ok(command) = commands.try_recv() {
            command.refuse(strings::SESSION_FORWARD_NOT_CONNECTED);
        }
        self.send(ForwardEvent::Active(Vec::new())).await;
        outcome
    }

    async fn start(&self, client: &SshClient) -> Option<Connection> {
        let manager = match ForwardManager::with_policy(client, self.policy) {
            Ok(manager) => manager,
            Err(err) => {
                tracing::debug!(error = %err, "port forwards not started");
                return None;
            }
        };
        let mut connection = Connection {
            manager,
            keys: Vec::new(),
        };
        for spec in &self.specs {
            match self.add(&connection.manager, spec).await {
                Ok(forward) => connection.keys.push((self.issue_key(), forward.id)),
                Err(err) => self.fail(spec, &err).await,
            }
        }
        let active = connection.active();
        self.shared.set(active.clone());
        let kinds = active.into_iter().map(|active| active.kind);
        self.send(ForwardEvent::Active(kinds.collect())).await;
        Some(connection)
    }

    fn issue_key(&self) -> ForwardKey {
        ForwardKey(self.next_key.fetch_add(1, Ordering::Relaxed))
    }

    async fn handle(&self, command: Command, connection: &mut Connection) {
        match command {
            Command::Add(spec, reply) => {
                let result = self.add_live(&spec, connection).await;
                match &result {
                    Ok(info) => self.send(ForwardEvent::Added(info.clone())).await,
                    Err(error) => self.fail(&spec, error).await,
                }
                // The asker may have stopped waiting.
                let _ = reply.send(result);
            }
            Command::Remove(key, reply) => {
                let result = self.remove_live(key, connection).await;
                if result.is_ok() {
                    self.send(ForwardEvent::Removed(key)).await;
                }
                let _ = reply.send(result);
            }
        }
    }

    async fn add_live(
        &self,
        spec: &PortForwardSpec,
        connection: &mut Connection,
    ) -> Result<ActiveForwardInfo, String> {
        if connection.keys.len() >= MAX_FORWARDS {
            return Err(strings::session_forward_limit(MAX_FORWARDS));
        }
        let forward = self.add(&connection.manager, spec).await?;
        let key = self.issue_key();
        connection.keys.push((key, forward.id));
        self.shared.set(connection.active());
        Ok(ActiveForwardInfo {
            key,
            kind: forward.kind,
        })
    }

    async fn remove_live(
        &self,
        key: ForwardKey,
        connection: &mut Connection,
    ) -> Result<(), String> {
        let id = connection
            .id_of(key)
            .ok_or_else(|| strings::session_forward_unknown(key))?;
        connection
            .manager
            .remove(id)
            .await
            .map_err(|err| err.to_string())?;
        connection.keys.retain(|(known, _)| *known != key);
        self.shared.set(connection.active());
        Ok(())
    }

    /// Starts `spec` on `manager`; its SOCKS login, when it asks for one, is read first. Every
    /// forward, saved or added later, starts here, so the login rules and (in the manager) the
    /// policy apply to all.
    async fn add(
        &self,
        manager: &ForwardManager,
        spec: &PortForwardSpec,
    ) -> Result<ActiveForward, String> {
        let login = match spec.socks_credential() {
            Some(credential) => Some(Arc::new(self.logins.read(credential).await?)),
            None => None,
        };
        let forward = PortForward::from_spec(spec, login).map_err(|err| err.to_string())?;
        manager.add(forward).await.map_err(|err| err.to_string())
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

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_socks_login_without_a_vault_says_whether_it_could_not_be_opened() {
        for (unopened, expected) in [
            (true, strings::SESSION_SOCKS_LOGIN_VAULT_UNOPENED),
            (false, strings::SESSION_SOCKS_LOGIN_NO_VAULT),
        ] {
            let logins = SocksLogins::new(None).with_vault_unopened(unopened);

            let read = logins.read(CredentialRef::random()).await;

            assert_eq!(read.err().as_deref(), Some(expected));
        }
    }
}
