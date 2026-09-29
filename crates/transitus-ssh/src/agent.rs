//! SSH agent integration: [`SshAgentClient`] connectors for each platform agent, runtime
//! selection via [`SystemAgent`], the [`AgentSigner`] publickey backend, and the relay used
//! when agent forwarding is explicitly enabled.
//!
//! Platforms (cfg-gated so both OSes compile):
//! - Unix: the socket at `SSH_AUTH_SOCK` (`UnixSocketAgent`).
//! - Windows: the OpenSSH agent named pipe `\\.\pipe\openssh-ssh-agent` (or `SSH_AUTH_SOCK`
//!   when it names a pipe) (`NamedPipeAgent`), then Pageant's shared-memory protocol
//!   (`PageantAgent`).
//!
//! Agent forwarding is off by default (security.md section 3). Enabling it is an explicit
//! [`SshConnectConfig::agent_forwarding`](crate::client::SshConnectConfig::agent_forwarding)
//! choice that emits [`SshWarning::AgentForwardingEnabled`](crate::events::SshWarning).

use std::sync::Arc;
use std::time::Duration;

use russh::keys::HashAlg;
use russh::keys::agent::AgentIdentity;
use russh::keys::agent::client::{AgentClient, AgentStream};
use tokio::sync::Mutex;

use crate::BoxFuture;
use crate::signer::{SignerContext, SignerError, SignerIdentity, SshSigner};

/// Type-erased agent byte stream (Unix socket, named pipe, Pageant, in-memory test stream).
pub type BoxedAgentStream = Box<dyn AgentStream + Send + Unpin>;

/// An agent client over any [`BoxedAgentStream`].
pub type DynAgentClient = AgentClient<BoxedAgentStream>;

/// Upper bound for opening an agent connection; russh's named-pipe connect otherwise retries
/// forever while the pipe reports busy.
pub const AGENT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Windows OpenSSH agent pipe path.
pub const OPENSSH_AGENT_PIPE: &str = r"\\.\pipe\openssh-ssh-agent";

/// Why an agent operation failed.
#[derive(Debug, thiserror::Error)]
pub enum AgentError {
    #[error("no SSH agent is available: {0}")]
    NotAvailable(String),
    #[error("could not connect to the SSH agent at {location}: {reason}")]
    Connect { location: String, reason: String },
    #[error("SSH agent protocol error: {0}")]
    Protocol(String),
    #[error("the SSH agent refused the request")]
    Refused,
}

impl AgentError {
    fn from_russh(err: russh::keys::Error) -> Self {
        match err {
            russh::keys::Error::AgentFailure => AgentError::Refused,
            other => AgentError::Protocol(other.to_string()),
        }
    }
}

/// Connects to one kind of SSH agent. Implementations are selected at runtime (see
/// [`SystemAgent`]); tests plug in in-memory agents the same way.
pub trait SshAgentClient: Send + Sync {
    /// Human-readable location ("unix socket /run/...", "Pageant", ...).
    fn describe(&self) -> String;

    /// Opens a new connection to the agent.
    fn connect(&self) -> BoxFuture<'_, Result<DynAgentClient, AgentError>>;
}

async fn bounded<F, T>(location: String, connect: F) -> Result<T, AgentError>
where
    F: Future<Output = Result<T, russh::keys::Error>>,
{
    match tokio::time::timeout(AGENT_CONNECT_TIMEOUT, connect).await {
        Ok(Ok(client)) => Ok(client),
        Ok(Err(err)) => Err(AgentError::Connect {
            location,
            reason: err.to_string(),
        }),
        Err(_) => Err(AgentError::Connect {
            location,
            reason: "timed out".into(),
        }),
    }
}

/// OpenSSH-compatible agent on a Unix domain socket.
#[cfg(unix)]
#[derive(Clone, Debug)]
pub struct UnixSocketAgent {
    path: std::path::PathBuf,
}

#[cfg(unix)]
impl UnixSocketAgent {
    pub fn new(path: impl Into<std::path::PathBuf>) -> Self {
        Self { path: path.into() }
    }

    /// The agent named by `SSH_AUTH_SOCK`, if set and non-empty.
    pub fn from_env() -> Option<Self> {
        std::env::var_os("SSH_AUTH_SOCK")
            .filter(|value| !value.is_empty())
            .map(Self::new)
    }
}

#[cfg(unix)]
impl SshAgentClient for UnixSocketAgent {
    fn describe(&self) -> String {
        format!("unix socket {}", self.path.display())
    }

    fn connect(&self) -> BoxFuture<'_, Result<DynAgentClient, AgentError>> {
        Box::pin(async move {
            let client = bounded(self.describe(), AgentClient::connect_uds(&self.path)).await?;
            Ok(client.dynamic())
        })
    }
}

/// Windows OpenSSH agent (or any agent) on a named pipe.
#[cfg(windows)]
#[derive(Clone, Debug)]
pub struct NamedPipeAgent {
    path: String,
}

#[cfg(windows)]
impl NamedPipeAgent {
    pub fn new(path: impl Into<String>) -> Self {
        Self { path: path.into() }
    }

    /// The Windows OpenSSH agent service pipe.
    pub fn openssh() -> Self {
        Self::new(OPENSSH_AGENT_PIPE)
    }
}

#[cfg(windows)]
impl SshAgentClient for NamedPipeAgent {
    fn describe(&self) -> String {
        format!("named pipe {}", self.path)
    }

    fn connect(&self) -> BoxFuture<'_, Result<DynAgentClient, AgentError>> {
        Box::pin(async move {
            let client =
                bounded(self.describe(), AgentClient::connect_named_pipe(&self.path)).await?;
            Ok(client.dynamic())
        })
    }
}

/// PuTTY's Pageant (Windows shared-memory protocol, via the `pageant` crate).
#[cfg(windows)]
#[derive(Clone, Copy, Debug, Default)]
pub struct PageantAgent;

#[cfg(windows)]
impl SshAgentClient for PageantAgent {
    fn describe(&self) -> String {
        "Pageant".into()
    }

    fn connect(&self) -> BoxFuture<'_, Result<DynAgentClient, AgentError>> {
        Box::pin(async move {
            let client = bounded(self.describe(), AgentClient::connect_pageant()).await?;
            Ok(client.dynamic())
        })
    }
}

/// The platform's agent(s), probed in order at connect time: the first candidate that
/// accepts a connection wins.
#[derive(Clone)]
pub struct SystemAgent {
    candidates: Vec<Arc<dyn SshAgentClient>>,
}

impl SystemAgent {
    /// Unix: `SSH_AUTH_SOCK`. Windows: `SSH_AUTH_SOCK` when it names a pipe, the OpenSSH
    /// agent pipe, then Pageant.
    pub fn detect() -> Self {
        #[allow(unused_mut)]
        let mut candidates: Vec<Arc<dyn SshAgentClient>> = Vec::new();
        #[cfg(unix)]
        if let Some(agent) = UnixSocketAgent::from_env() {
            candidates.push(Arc::new(agent));
        }
        #[cfg(windows)]
        {
            if let Some(sock) = std::env::var_os("SSH_AUTH_SOCK") {
                let sock = sock.to_string_lossy().into_owned();
                if sock.starts_with(r"\\.\pipe\") && sock != OPENSSH_AGENT_PIPE {
                    candidates.push(Arc::new(NamedPipeAgent::new(sock)));
                }
            }
            candidates.push(Arc::new(NamedPipeAgent::openssh()));
            candidates.push(Arc::new(PageantAgent));
        }
        Self { candidates }
    }

    pub fn from_candidates(candidates: Vec<Arc<dyn SshAgentClient>>) -> Self {
        Self { candidates }
    }
}

impl SshAgentClient for SystemAgent {
    fn describe(&self) -> String {
        let names: Vec<String> = self.candidates.iter().map(|c| c.describe()).collect();
        if names.is_empty() {
            "no agent configured".into()
        } else {
            names.join(", then ")
        }
    }

    fn connect(&self) -> BoxFuture<'_, Result<DynAgentClient, AgentError>> {
        Box::pin(async move {
            let mut last = AgentError::NotAvailable(self.describe());
            for candidate in &self.candidates {
                match candidate.connect().await {
                    Ok(client) => return Ok(client),
                    Err(err) => {
                        tracing::debug!(agent = %candidate.describe(), error = %err, "ssh agent candidate unavailable");
                        last = err;
                    }
                }
            }
            Err(last)
        })
    }
}

/// Publickey backend signing through an SSH agent. The connection is opened on first use and
/// closed by [`SshSigner::auth_finished`]. An unreachable or locked agent yields an error or
/// no identities, which the publickey method treats as "not applicable".
pub struct AgentSigner {
    agent: Arc<dyn SshAgentClient>,
    client: Mutex<Option<DynAgentClient>>,
}

impl AgentSigner {
    pub fn new(agent: Arc<dyn SshAgentClient>) -> Self {
        Self {
            agent,
            client: Mutex::new(None),
        }
    }
}

impl SshSigner for AgentSigner {
    fn name(&self) -> &str {
        "agent"
    }

    fn identities<'a>(
        &'a self,
        _context: &'a SignerContext<'a>,
    ) -> BoxFuture<'a, Result<Vec<SignerIdentity>, SignerError>> {
        Box::pin(async move {
            let mut guard = self.client.lock().await;
            if guard.is_none() {
                *guard = Some(self.agent.connect().await?);
            }
            let client = guard.as_mut().ok_or(SignerError::Disconnected)?;
            let identities = client
                .request_identities()
                .await
                .map_err(AgentError::from_russh)?;
            Ok(identities
                .into_iter()
                .map(|identity| match identity {
                    AgentIdentity::PublicKey { key, comment } => {
                        SignerIdentity::from_key(key, comment)
                    }
                    AgentIdentity::Certificate {
                        certificate,
                        comment,
                    } => SignerIdentity::from_certificate(certificate, comment),
                })
                .collect())
        })
    }

    fn sign<'a>(
        &'a self,
        _context: &'a SignerContext<'a>,
        identity: &'a SignerIdentity,
        hash_alg: Option<HashAlg>,
        data: &'a [u8],
    ) -> BoxFuture<'a, Result<Vec<u8>, SignerError>> {
        Box::pin(async move {
            let mut guard = self.client.lock().await;
            if guard.is_none() {
                *guard = Some(self.agent.connect().await?);
            }
            let client = guard.as_mut().ok_or(SignerError::Disconnected)?;
            let signed = client
                .sign_request(&identity.to_agent_identity(), hash_alg, data.to_vec())
                .await
                .map_err(AgentError::from_russh)?;
            strip_signed_prefix(data, signed)
        })
    }

    fn auth_finished(&self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            self.client.lock().await.take();
        })
    }
}

/// russh's agent client returns `data || string(signature-blob)`; recover the blob.
fn strip_signed_prefix(data: &[u8], signed: Vec<u8>) -> Result<Vec<u8>, SignerError> {
    let malformed = || SignerError::Agent(AgentError::Protocol("malformed signature".into()));
    let rest = signed
        .strip_prefix(data)
        .ok_or_else(malformed)?
        .split_first_chunk::<4>()
        .ok_or_else(malformed)?;
    let (len, blob) = rest;
    if usize::try_from(u32::from_be_bytes(*len)).ok() != Some(blob.len()) {
        return Err(malformed());
    }
    Ok(blob.to_vec())
}

/// Relays one server-opened `auth-agent@openssh.com` channel to the local agent until either
/// side closes. Only reachable when agent forwarding was explicitly enabled.
pub(crate) async fn relay_agent_channel(
    channel: russh::Channel<russh::client::Msg>,
    agent: Arc<dyn SshAgentClient>,
) {
    let mut agent_stream = match agent.connect().await {
        Ok(client) => client.into_inner(),
        Err(err) => {
            tracing::warn!(error = %err, "agent forwarding: local agent unavailable");
            let _ = channel.close().await;
            return;
        }
    };
    let mut channel_stream = channel.into_stream();
    if let Err(err) = tokio::io::copy_bidirectional(&mut channel_stream, &mut agent_stream).await {
        tracing::debug!(error = %err, "agent forwarding relay ended with an error");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strip_signed_prefix_recovers_blob_and_rejects_mismatch() {
        let data = [1u8, 2, 3];
        let signed = vec![1, 2, 3, 0, 0, 0, 2, 7, 8];
        assert_eq!(strip_signed_prefix(&data, signed).unwrap(), vec![7, 8]);

        let wrong_prefix = vec![9, 2, 3, 0, 0, 0, 2, 7, 8];
        assert!(strip_signed_prefix(&data, wrong_prefix).is_err());
        let wrong_len = vec![1, 2, 3, 0, 0, 0, 5, 7, 8];
        assert!(strip_signed_prefix(&data, wrong_len).is_err());
    }

    #[tokio::test]
    async fn system_agent_without_candidates_is_not_available() {
        let agent = SystemAgent::from_candidates(Vec::new());
        assert!(matches!(
            agent.connect().await,
            Err(AgentError::NotAvailable(_))
        ));
    }
}
