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
use transitus_core::model::{KeepaliveProfile, TransferLimit, TransferMode};
use transitus_proto::keepalive::{
    ActivityTracker, KeepaliveHooks, KeepaliveScheduler, ProtocolKeepaliveHook,
};
use transitus_proto::lifecycle::TaskProbe;
use transitus_proto::transport::{TransportError, TransportEvent};
use transitus_ssh::BoxFuture;
use transitus_ssh::client::{DEFAULT_KEEPALIVE_REPLY_TIMEOUT, SshClient};
use transitus_ssh::events::{NegotiatedAlgorithms, SshWarning};
use transitus_ssh::profile::legacy_in_use;
use transitus_ssh::scp::{ScpOptions, TransferSetupError, prepare_transfers};
use transitus_ssh::transfer::{DestinationProbe, TransferQueue};

use super::warnings::WarningCollector;
use super::{AttemptReport, FileConnect, Link, LinkEnd};
use crate::file_browser::RemoteSide;
use crate::session::Sessions;
use crate::session::connect::ConnectError;
use crate::session::failure_cause::FailureCause;
use crate::session::spec::{ConnectSpec, FileProtocol};
use crate::session::status_bar::Warning;
use crate::session::transports::SshDialer;
use crate::strings;

/// Connects an SFTP or SCP session's tab (see the module docs).
pub struct SshFiles {
    dialer: SshDialer,
    label: &'static str,
    mode: TransferMode,
    limit: TransferLimit,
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
        let limit = spec.transfer_limit();
        Ok(Self {
            dialer,
            label,
            mode,
            limit,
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
        let collector = WarningCollector::new(self.dialer.subscribe_events());
        let dial = self.dialer.dial_reporting(report);
        let keepalive = self.dialer.keepalive().cloned();
        let knock_notice = self.dialer.knock_notice.clone();
        let mode = self.mode;
        let limit = self.limit;
        Box::pin(async move {
            let (client, ssh_warnings) = collector.run(dial).await;
            let client = Arc::new(client?);
            let warnings =
                connection_warnings(client.negotiated().as_ref(), knock_notice, &ssh_warnings);
            // A reconnect keeps the queue but takes the limit the session has now.
            let queue = queue.unwrap_or_else(TransferQueue::current);
            queue.set_max_concurrent(limit.cap());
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

/// The standing warnings of a dialled connection: legacy algorithms only when it negotiated
/// them, then the port knock notice, then what the dial warned about.
fn connection_warnings(
    negotiated: Option<&NegotiatedAlgorithms>,
    knock_notice: Option<String>,
    ssh: &[SshWarning],
) -> Vec<String> {
    let legacy = negotiated
        .map(legacy_in_use)
        .filter(|used| !used.is_empty())
        .map(|used| {
            Warning::LegacyNegotiated {
                names: used.iter().map(|used| used.name).collect(),
            }
            .text()
        });
    legacy
        .into_iter()
        .chain(knock_notice)
        .chain(WarningCollector::lines(ssh))
        .collect()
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

#[cfg(test)]
mod tests {
    use super::*;

    fn negotiated(host_key: &str) -> NegotiatedAlgorithms {
        NegotiatedAlgorithms {
            kex: "curve25519-sha256".into(),
            host_key: host_key.into(),
            client_cipher: "chacha20-poly1305@openssh.com".into(),
            server_cipher: "chacha20-poly1305@openssh.com".into(),
            client_mac: "none".into(),
            server_mac: "none".into(),
            strict_kex: true,
            host_key_fingerprint: None,
        }
    }

    #[test]
    fn a_modern_negotiation_has_no_legacy_warning() {
        let warnings = connection_warnings(Some(&negotiated("ssh-ed25519")), None, &[]);

        assert!(warnings.is_empty(), "{warnings:?}");
    }

    #[test]
    fn a_legacy_negotiation_warns_before_the_knock_notice() {
        let warnings = connection_warnings(Some(&negotiated("ssh-rsa")), Some("knock".into()), &[]);

        assert_eq!(warnings.len(), 2, "{warnings:?}");
        assert!(
            warnings[0].contains("legacy SSH algorithms"),
            "{warnings:?}"
        );
        assert!(warnings[0].contains("ssh-rsa"), "{warnings:?}");
        assert_eq!(warnings[1], "knock");
    }

    #[test]
    fn without_a_negotiation_only_the_knock_notice_remains() {
        assert_eq!(
            connection_warnings(None, Some("knock".into()), &[]),
            ["knock".to_owned()]
        );
    }

    #[test]
    fn ssh_warnings_follow_the_other_lines_once_each() {
        let hosts = SshWarning::KnownHostsUnreadable("hosts".into());
        let revocation = SshWarning::RevocationUnreadable("revoked".into());

        let warnings = connection_warnings(
            Some(&negotiated("ssh-rsa")),
            Some("knock".into()),
            &[hosts.clone(), revocation.clone(), hosts.clone()],
        );

        assert_eq!(warnings.len(), 4, "{warnings:?}");
        assert!(warnings[0].contains("ssh-rsa"), "{warnings:?}");
        assert_eq!(warnings[1], "knock");
        assert_eq!(warnings[2], Warning::Ssh(hosts).text());
        assert_eq!(warnings[3], Warning::Ssh(revocation).text());
    }
}
