//! The SFTP panel of an SSH session tab: 5-7's panel wired to 5-11's sessions.
//!
//! # On demand, not automatic
//!
//! The "Open SFTP" tab of the drawer (`panels::sftp_launcher`) offers it for the active tab of the
//! focused window when that is a connected SSH tab; the panel is created when the user presses
//! it and the launcher then reads "Close SFTP". Opening one on every connect would put a two-pane
//! browser in the bottom drawer for every shell tab (most are never used for file transfer) and
//! would open an extra SFTP channel on servers that only offer a shell.
//!
//! # Life of a panel
//!
//! 1. [`SessionSftp::toggle`] takes the tab's live client ([`Sessions::ssh_client`]) and returns
//!    a task that runs an [`OpenJob`]: a `TransferQueue::new(Handle::current())` (built inside the
//!    task, because `update` runs outside the tokio runtime) with the backend the session's
//!    [`TransferMode`] asks for registered on it (`transitus_ssh::scp::prepare_transfers`), and an
//!    `SftpSession` on a new channel for the browse panes.
//! 2. [`SessionSftp::on_message`] opens the panel through [`SftpHost`]. A server without the
//!    `sftp` subsystem opens the panel when the transfer mode allows SCP (and a notice
//!    otherwise): browsed over the server's POSIX shell when it has one, with typed remote paths
//!    when not; a connection that ended or was replaced while opening opens no panel, and the
//!    session is never touched either way.
//! 3. The panel closes (its transfers are cancelled and its channel released) when the user
//!    presses "Close SFTP" (in the launcher or the panel header), when its tab closes
//!    ([`SessionSftp::close`], called next to `Sessions::close` on every `TabClosed`), and when the
//!    connection ends or is replaced by a reconnect ([`SessionSftp::reconcile`], called after
//!    every session change).
//!
//! An opened panel becomes a tab of the bottom strip and opens as the bottom drawer. "Close SFTP"
//! (and Ctrl+Shift+F) always closes the panel, whether or not the drawer shows it, so the
//! button's label stays true.
//!
//! The panel key is `<session key>#<n>` with the smallest `n` no live panel of that session
//! uses, so the layout file does not grow with every connection.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, Weak};

use iced::Task;
use tokio::runtime::Handle;
use transitus_core::model::TransferMode;
use transitus_ssh::client::SshClient;
use transitus_ssh::error::SshError;
use transitus_ssh::scp::{ScpOptions, TransferSetupError, prepare_transfers};
use transitus_ssh::sftp::{RemoteFs, SftpError, SftpSession};
use transitus_ssh::transfer::{DestinationProbe, TransferProtocol, TransferQueue};

use super::Sessions;
use super::status_bar::clean_remote_text;
use crate::app;
use crate::file_browser::RemoteSide;
use crate::panels::sftp_panel::{OpenSpec, SftpHost, SftpKey, TypedSpec};
use crate::panels::{PanelId, Panels};
use crate::strings;
use crate::workspace::TabId;

/// Longest remote error text shown in a notice, in characters.
const MAX_REASON_CHARS: usize = 200;

/// A panel that is open, and the connection it belongs to.
struct Panel {
    key: SftpKey,
    /// Identifies the connection (held weakly: the session owns the client's lifetime).
    client: Weak<SshClient>,
}

/// Which SSH tabs have an SFTP panel open (or opening). See the module docs.
#[derive(Default)]
pub struct SessionSftp {
    open: BTreeMap<TabId, Panel>,
    opening: BTreeMap<TabId, SftpKey>,
}

/// What an [`OpenJob`] opened.
#[derive(Clone)]
pub struct Ready {
    /// Browses the server (SFTP, or its POSIX shell when it has no SFTP); `None` when only SCP
    /// with typed paths is left.
    sftp: Option<Arc<dyn RemoteFs>>,
    queue: TransferQueue,
    /// What the queue's backend speaks: the session's transfer mode, as prepared.
    protocol: TransferProtocol,
    /// Asks the server whether a path exists over SCP, for the panel that has no SFTP.
    probe: Option<Arc<dyn DestinationProbe>>,
}

impl fmt::Debug for Ready {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ready").finish_non_exhaustive()
    }
}

/// Answers of the open task; routed to [`SessionSftp::on_message`].
#[derive(Clone, Debug)]
pub enum Message {
    Opened {
        tab: TabId,
        key: SftpKey,
        client: Weak<SshClient>,
        /// `Err` carries the notice text.
        result: Result<Ready, String>,
    },
}

/// The asynchronous half of opening a panel: SFTP on a new channel of the tab's connection.
pub struct OpenJob {
    tab: TabId,
    key: SftpKey,
    client: Arc<SshClient>,
    mode: TransferMode,
}

impl OpenJob {
    pub async fn run(self) -> Message {
        let client = Arc::downgrade(&self.client);
        let result = open(&self.client, self.mode).await;
        Message::Opened {
            tab: self.tab,
            key: self.key,
            client,
            result,
        }
    }
}

/// Registers the transfer backend `mode` asks for and opens the SFTP the panel browses with.
///
/// The browse panes and the transfer planning (`plan_upload`, `plan_download`) list and stat the
/// server over SFTP, and SCP has no listing: in [`TransferMode::Scp`] SFTP is opened here for
/// browsing only and the queue gets only the SCP backend, so the bytes still move over SCP.
/// When the server refuses the `sftp` subsystem and SCP is what the mode allows (a fall back,
/// or [`TransferMode::Scp`]) the panel browses over the server's POSIX shell when it has one
/// ([`RemoteSide::over_scp`]); otherwise there is nothing to browse with, and `sftp` is `None`:
/// the panel then takes typed remote paths.
async fn open(client: &SshClient, mode: TransferMode) -> Result<Ready, String> {
    let queue = TransferQueue::new(Handle::current());
    let setup = prepare_transfers(client, mode, &queue, ScpOptions::default())
        .await
        .map_err(|err| match err {
            TransferSetupError::Sftp(err) => sftp_unavailable(&err),
            TransferSetupError::Scp(err) => strings::session_scp_unavailable(&clean_remote_text(
                &err.to_string(),
                MAX_REASON_CHARS,
            )),
        })?;
    let sftp: Option<Arc<dyn RemoteFs>> = match setup.sftp {
        Some(sftp) => Some(sftp),
        None if setup.fell_back => None,
        None => match SftpSession::open(client).await {
            Ok(sftp) => Some(Arc::new(sftp)),
            Err(SftpError::Ssh(SshError::ChannelRequestRefused("sftp"))) => None,
            Err(err) => return Err(sftp_unavailable(&err)),
        },
    };
    let probe = setup
        .scp
        .map(|backend| backend as Arc<dyn DestinationProbe>);
    let (sftp, probe) = match sftp {
        Some(sftp) => (Some(sftp), probe),
        None => match RemoteSide::over_scp(setup.shell_fs, probe).await {
            RemoteSide::Browse { fs, .. } => (Some(fs), None),
            RemoteSide::Typed { probe, .. } => (None, probe),
        },
    };
    Ok(Ready {
        sftp,
        queue,
        protocol: setup.protocol,
        probe,
    })
}

fn sftp_unavailable(err: &impl fmt::Display) -> String {
    strings::session_sftp_unavailable(&clean_remote_text(&err.to_string(), MAX_REASON_CHARS))
}

impl SessionSftp {
    /// Whether `tab` has a panel open (the launcher reads "Close SFTP").
    pub fn is_open(&self, tab: TabId) -> bool {
        self.open.contains_key(&tab)
    }

    /// The id of the panel `tab` has open.
    pub fn panel_id(&self, tab: TabId) -> Option<PanelId> {
        self.open.get(&tab).map(|panel| panel.key.panel_id())
    }

    /// Tests: records a panel opened by hand as `tab`'s.
    #[cfg(test)]
    pub fn adopt(&mut self, tab: TabId, key: SftpKey, client: Weak<SshClient>) {
        self.open.insert(tab, Panel { key, client });
    }

    /// The bar's SFTP button: closes the tab's panel, or starts opening one.
    pub fn toggle(
        &mut self,
        tab: TabId,
        sessions: &mut Sessions,
        host: &mut SftpHost,
        panels: &mut Panels<app::Message>,
    ) -> Task<app::Message> {
        if self.is_open(tab) {
            return self.close(tab, host, panels);
        }
        match self.begin(tab, sessions) {
            Ok(Some(job)) => Task::perform(job.run(), app::Message::SessionSftp),
            Ok(None) => Task::none(),
            Err(notice) => {
                sessions.notify(notice);
                Task::none()
            }
        }
    }

    /// Reserves a panel key for `tab`; `None` while one is already opening.
    pub fn begin(&mut self, tab: TabId, sessions: &Sessions) -> Result<Option<OpenJob>, String> {
        if self.opening.contains_key(&tab) {
            return Ok(None);
        }
        let not_connected = || strings::SESSION_SFTP_NOT_CONNECTED.to_owned();
        let client = sessions
            .ssh_client(tab)
            .filter(|_| sessions.is_connected(tab))
            .ok_or_else(not_connected)?;
        let spec = sessions.spec(tab).ok_or_else(not_connected)?;
        let mode = spec.transfer_mode();
        let key = self.free_key(&spec.key.to_string());
        self.opening.insert(tab, key.clone());
        Ok(Some(OpenJob {
            tab,
            key,
            client,
            mode,
        }))
    }

    /// The smallest `<session>#<n>` no open or opening panel uses.
    fn free_key(&self, session: &str) -> SftpKey {
        let used = |candidate: &SftpKey| {
            self.open.values().any(|panel| &panel.key == candidate)
                || self.opening.values().any(|key| key == candidate)
        };
        (0_u32..)
            .map(|n| SftpKey::new(format!("{session}#{n}")))
            .find(|candidate| !used(candidate))
            .unwrap_or_else(|| SftpKey::new(session))
    }

    /// Opens the panel for a finished [`OpenJob`], unless its connection is gone.
    pub fn on_message(
        &mut self,
        message: Message,
        sessions: &mut Sessions,
        host: &mut SftpHost,
        panels: &mut Panels<app::Message>,
    ) -> Task<app::Message> {
        let Message::Opened {
            tab,
            key,
            client,
            result,
        } = message;
        self.opening.remove(&tab);
        if !Self::is_connection(tab, &client, sessions) {
            // The connection ended or was replaced meanwhile; dropping the result closes its
            // channel and nothing is shown for a panel nobody asked for any more.
            return Task::none();
        }
        let ready = match result {
            Ok(ready) => ready,
            Err(notice) => {
                sessions.notify(notice);
                return Task::none();
            }
        };
        let session_name = sessions
            .spec(tab)
            .map_or_else(String::new, |spec| spec.title.clone());
        let opened = match ready.sftp {
            Some(remote) => host.open_for_session(
                panels,
                OpenSpec {
                    tab,
                    key: key.clone(),
                    session_name,
                    remote,
                    queue: ready.queue,
                    protocol: ready.protocol,
                    local_start: None,
                },
            ),
            None => host.open_typed_for_session(
                panels,
                TypedSpec {
                    tab,
                    key: key.clone(),
                    session_name,
                    queue: ready.queue,
                    local_start: None,
                    probe: ready.probe,
                },
            ),
        };
        match opened {
            Ok(task) => {
                self.open.insert(tab, Panel { key, client });
                task
            }
            Err(err) => {
                sessions.notify(strings::session_sftp_panel_failed(&err.to_string()));
                Task::none()
            }
        }
    }

    /// Closes `tab`'s panel, if it has one: unfinished transfers are cancelled and the SFTP
    /// channel is released with the panel. Call next to `Sessions::close` on `TabClosed`.
    pub fn close(
        &mut self,
        tab: TabId,
        host: &mut SftpHost,
        panels: &mut Panels<app::Message>,
    ) -> Task<app::Message> {
        self.opening.remove(&tab);
        self.open
            .remove(&tab)
            .and_then(|panel| host.close_for_session(panels, &panel.key))
            .unwrap_or_else(Task::none)
    }

    /// Closes the panels whose connection has ended or been replaced (disconnect, lost
    /// connection, reconnect). Call after every change to the sessions.
    pub fn reconcile(
        &mut self,
        sessions: &Sessions,
        host: &mut SftpHost,
        panels: &mut Panels<app::Message>,
    ) -> Task<app::Message> {
        let stale: Vec<TabId> = self
            .open
            .iter()
            .filter(|(tab, panel)| !Self::is_connection(**tab, &panel.client, sessions))
            .map(|(tab, _)| *tab)
            .collect();
        Task::batch(stale.into_iter().map(|tab| self.close(tab, host, panels)))
    }

    /// Whether `client` is `tab`'s live, connected SSH connection.
    fn is_connection(tab: TabId, client: &Weak<SshClient>, sessions: &Sessions) -> bool {
        sessions.is_connected(tab)
            && sessions
                .ssh_client(tab)
                .is_some_and(|current| Weak::ptr_eq(client, &Arc::downgrade(&current)))
    }
}
