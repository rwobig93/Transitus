//! SFTP and SCP sessions in file-manager tabs: one SSH connection per tab, dialled with the
//! terminal sessions' verifier, prompts, credentials, algorithms and jump chain
//! (`SshDialer`), with no shell on it.
//!
//! - An SFTP session opens the `sftp` subsystem, browses with it and transfers over it; a
//!   server without SFTP is an error (the session editor has no transfer mode for it).
//! - An SCP session registers SCP only and never touches the `sftp` subsystem: the browser
//!   lists and changes the server over its POSIX shell when it has one, and takes typed remote
//!   paths otherwise (`file_browser`, "Servers without SFTP"). Transfers go over SCP either way.
//!
//! The connection closes when its guard drops (Disconnect, a reconnect, the tab closing). The
//! session's protocol keepalive pings the server while the connection is up; missed replies
//! end the connection, which the tab then reports as lost.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use tokio::sync::broadcast;
use transitus_core::model::{KeepaliveProfile, TransferMode};
use transitus_proto::keepalive::{
    ActivityTracker, KeepaliveHooks, KeepaliveScheduler, ProtocolKeepaliveHook,
};
use transitus_proto::lifecycle::TaskProbe;
use transitus_proto::transport::{TransportError, TransportEvent};
use transitus_ssh::BoxFuture;
use transitus_ssh::client::{DEFAULT_KEEPALIVE_REPLY_TIMEOUT, SshClient};
use transitus_ssh::scp::{ScpOptions, TransferSetupError, prepare_transfers};
use transitus_ssh::transfer::{DestinationProbe, TransferQueue};

use super::{AttemptReport, FileConnect, Link, LinkEnd};
use crate::file_browser::RemoteSide;
use crate::session::Sessions;
use crate::session::connect::ConnectError;
use crate::session::failure_cause::FailureCause;
use crate::session::spec::{ConnectSpec, FileProtocol};
use crate::session::transports::SshDialer;
use crate::strings;

/// Connects an SFTP or SCP session's tab (see the module docs).
pub struct SshFiles {
    dialer: SshDialer,
    label: &'static str,
    mode: TransferMode,
}

impl SshFiles {
    /// The recipe of SFTP or SCP session `spec`, dialled through `sessions`; the error is a
    /// notice.
    pub fn new(spec: &ConnectSpec, sessions: &Sessions) -> Result<Self, String> {
        let (mode, label) = match spec.files {
            Some(FileProtocol::Sftp) => (TransferMode::Sftp, strings::FILES_SFTP),
            Some(FileProtocol::Scp) => (TransferMode::Scp, strings::FILES_SCP),
            Some(FileProtocol::Ftp) | None => {
                return Err(strings::FILES_NOT_A_FILE_SESSION.to_owned());
            }
        };
        let dialer = sessions.file_dialer(spec)?;
        Ok(Self {
            dialer,
            label,
            mode,
        })
    }

    /// What the tab's status line calls the connection.
    pub fn label(&self) -> &'static str {
        self.label
    }
}

impl FileConnect for SshFiles {
    fn connect(
        &self,
        queue: Option<TransferQueue>,
        report: AttemptReport,
    ) -> BoxFuture<'static, Result<Link, ConnectError>> {
        let dial = self.dialer.dial_reporting(report);
        let keepalive = self.dialer.keepalive().cloned();
        let warnings: Vec<String> = self
            .dialer
            .legacy
            .iter()
            .chain(&self.dialer.knock_notice)
            .cloned()
            .collect();
        let mode = self.mode;
        Box::pin(async move {
            let client = Arc::new(dial.await?);
            let queue = queue.unwrap_or_else(TransferQueue::current);
            let setup = match prepare_transfers(&client, mode, &queue, ScpOptions::default()).await
            {
                Ok(setup) => setup,
                Err(err) => {
                    let _ = client.disconnect().await;
                    return Err(setup_failed(&err));
                }
            };
            let remote = match setup.sftp {
                Some(fs) => RemoteSide::Browse {
                    fs,
                    protocol: setup.protocol,
                },
                None => {
                    let probe = setup
                        .scp
                        .map(|backend| backend as Arc<dyn DestinationProbe>);
                    RemoteSide::over_scp(setup.shell_fs, probe).await
                }
            };
            let identity = client
                .negotiated()
                .and_then(|negotiated| negotiated.host_key_fingerprint);
            let watched = client.clone();
            let silent = Arc::new(AtomicBool::new(false));
            let ended = silent.clone();
            Ok(Link {
                queue,
                remote,
                warnings,
                identity,
                ended: Box::pin(async move {
                    let end = watched.closed().await;
                    // The keepalive closes the connection itself, which the SSH layer reports
                    // as a plain disconnect.
                    let cause = if ended.load(Ordering::SeqCst) {
                        Some(FailureCause::Unresponsive)
                    } else {
                        FailureCause::of_end(&end)
                    };
                    LinkEnd::caused(cause, end.describe())
                }),
                connection: Box::new(SshConnection::new(client, keepalive, silent)),
            })
        })
    }
}

pub(super) fn setup_failed(err: &TransferSetupError) -> ConnectError {
    let (cause, text) = match err {
        TransferSetupError::Sftp(err) => (FailureCause::SftpUnavailable, err.to_string()),
        TransferSetupError::Scp(err) => (FailureCause::ScpUnavailable, err.to_string()),
    };
    ConnectError {
        text,
        cause: Some(cause),
        ..ConnectError::default()
    }
}

/// Holds a file session's SSH connection open; dropping it disconnects, which closes every
/// channel on it, and stops the keepalive.
struct SshConnection {
    client: Arc<SshClient>,
    _keepalive: Option<KeepaliveScheduler>,
}

impl SshConnection {
    /// Must run inside the runtime: the keepalive is a task.
    /// `silent` is set when the keepalive gave up on the server, before it closes the
    /// connection.
    fn new(
        client: Arc<SshClient>,
        profile: Option<KeepaliveProfile>,
        silent: Arc<AtomicBool>,
    ) -> Self {
        let keepalive = profile
            .filter(|profile| profile.protocol_keepalive.is_some())
            .map(|profile| Self::keepalive(&client, profile, silent));
        Self {
            client,
            _keepalive: keepalive,
        }
    }

    /// Pings the server on the profile's schedule (the client held weakly); when too many pings
    /// go unanswered the connection is closed, which ends the tab's connection as lost.
    fn keepalive(
        client: &Arc<SshClient>,
        profile: KeepaliveProfile,
        silent: Arc<AtomicBool>,
    ) -> KeepaliveScheduler {
        let pinged = Arc::downgrade(client);
        let hook = ProtocolKeepaliveHook::new(move || {
            let client = pinged.upgrade();
            async move {
                let client = client.ok_or(TransportError::Closed)?;
                client
                    .ping(DEFAULT_KEEPALIVE_REPLY_TIMEOUT)
                    .await
                    .map_err(|err| TransportError::Keepalive(err.to_string()))
            }
        });
        let (events, mut heard) = broadcast::channel(4);
        let closed = Arc::downgrade(client);
        // Ends with the scheduler, which holds the only sender.
        tokio::spawn(async move {
            loop {
                match heard.recv().await {
                    Ok(TransportEvent::KeepaliveTimeout { .. }) => {
                        silent.store(true, Ordering::SeqCst);
                        if let Some(client) = closed.upgrade() {
                            let _ = client.disconnect().await;
                        }
                        return;
                    }
                    Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => {}
                    Err(broadcast::error::RecvError::Closed) => return,
                }
            }
        });
        KeepaliveScheduler::spawn(
            profile,
            KeepaliveHooks {
                protocol: Some(hook),
                custom_write: None,
            },
            Arc::new(ActivityTracker::new()),
            events,
            TaskProbe::new(),
        )
    }
}

impl Drop for SshConnection {
    fn drop(&mut self) {
        let client = self.client.clone();
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move {
                let _ = client.disconnect().await;
            });
        }
    }
}
