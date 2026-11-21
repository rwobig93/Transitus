//! File-manager tabs: a file session (SFTP, SCP or FTP) opens a workspace tab whose body is the
//! dual-pane file browser (`file_browser`): this computer on the left, the server on the right,
//! the transfer queue beside them.
//!
//! # Layout of the code
//!
//! - [`tab`] is the tab ([`FilesTab`], the content of a `Content::Files`): the browser, its
//!   queue and the current connection, with a status line;
//! - [`ssh`] connects SFTP and SCP sessions ([`ssh::SshFiles`]) over the terminal sessions' SSH
//!   dialer (same host key verifier, prompts, credentials, algorithms and jump chain);
//! - [`ftp`] connects FTP and FTPS sessions ([`ftp::FtpFiles`]) with the same prompt dialogs,
//!   vault and proxy or jump chain, and one FTPS certificate trust for the app;
//! - this file is the registry, [`FileSessions`]: it opens the tabs, starts their connections
//!   and routes what the connection tasks report (one hub, tagged with the tab), like `vnc`.
//!
//! # The protocol seam
//!
//! The registry and the tab know no protocol. A protocol implements [`FileConnect`]: given the
//! tab's queue (none on the first connect) it connects and returns a [`Link`] - the server side
//! for the browser (a `RemoteFs` to browse, or typed paths), the queue with its transfer backend
//! registered, standing warnings, a future that ends with the connection and a guard that holds
//! it open. [`FileSessions::open`] takes an [`OpenRequest`] with that recipe and an [`Origin`]
//! (what to read again on a reconnect); [`FileSessions::reconnect`] has one arm per origin.
//!
//! # Lifecycle
//!
//! 1. A saved or quick SFTP/SCP/FTP session goes through the terminal sessions' resolution
//!    (saved spec, credential username, vault unlock, username prompt); `Sessions` hands the
//!    resolved spec back ([`crate::session::FileOpen`]) instead of opening a terminal, and the app
//!    calls [`FileSessions::open_file_session`]. A restored layout's `files` placeholder comes the same
//!    way, through `Sessions::restore`, and is replaced in place.
//! 2. The tab connects on a background task: one connection per tab. Listings and transfers
//!    run on background tasks too; nothing polls the connection: its end arrives as
//!    [`Message::Ended`] from a task waiting on it.
//! 3. A connection that ends (lost, or Disconnect) leaves the tab with its panes and queue:
//!    running transfers fail and keep the part they wrote. Reconnect (status line, tab menu,
//!    Ctrl+Shift+R) connects again into the same tab; the queue gets the new backend and the
//!    browser the new server side, so Resume continues a failed transfer from its part.
//! 4. Closing the tab (any path) drops it: its transfers are cancelled, their temporary files
//!    removed and then the connection closed, on a bounded background task. The app reports the
//!    close to [`FileSessions::tab_closed`], which forgets the tab's record. The tab's download
//!    cache (the copies of server files opened from it) is removed with the tab's browser, on
//!    every close path; the app clears the cache folders a killed process left at start.

pub mod ftp;
pub mod ssh;
pub mod tab;
#[cfg(test)]
mod tests;

use std::any::Any;
use std::collections::BTreeMap;
use std::fmt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};

use iced::{Subscription, Task, window};
use tokio::sync::mpsc;
use transitus_core::model::SessionId;
use transitus_core::settings::{EffectiveSettings, LockedFields};
use transitus_core::tab_title::TabTitle;
use transitus_proto::attempts::AttemptEvent;
use transitus_ssh::BoxFuture;
use transitus_ssh::transfer::TransferQueue;

pub use self::tab::{FilesTab, Status, TabMessage};
use crate::file_browser::{
    self, FileCache, FileSplits, HostEvent, LocalFs, OsFs, RemoteSide, pick_drop_target,
};
use crate::session::connect::ConnectError;
use crate::session::failure_cause::{Endpoint, FailureCause};
use crate::session::spec::{ConnectSpec, FileProtocol};
use crate::session::{FileOpen, Sessions};
use crate::strings;
use crate::widgets::failure_panel::{FailureReason, FailureReport};
use crate::window_modes::{self, WindowModes};
use crate::windows::FromWindow;
use crate::workspace::{self, ConnState, Content, TabId, TitleRule};

/// What a protocol's connect hands a tab once the server is reachable (see the module docs).
pub struct Link {
    /// The queue the connect was given (a new one on the first connect), with the backend of
    /// `remote`'s protocol registered on it.
    pub queue: TransferQueue,
    pub remote: RemoteSide,
    /// Shown in the tab for the connection's life (legacy algorithms, an unencrypted protocol).
    pub warnings: Vec<String>,
    /// The fingerprint of the server identity the connection was accepted with: `SHA256:...` for
    /// an SSH host key, `sha256:<hex>` for an FTPS certificate; `None` for plain FTP.
    pub identity: Option<String>,
    /// Ends when the connection ends by itself, with how it ended.
    pub ended: BoxFuture<'static, LinkEnd>,
    /// Holds the connection open; dropping it closes the connection and all opened on it.
    pub connection: Box<dyn Any + Send + Sync>,
}

/// How a connection ended or failed to start: the error as it came, and what brought it down
/// when that is known.
pub struct LinkEnd {
    cause: Option<FailureCause>,
    /// The machine and port the connect failed at, for the sentence of a cause about reaching it.
    at: Option<Endpoint>,
    detail: String,
}

impl LinkEnd {
    /// An end that carries `cause` for the error `detail`.
    pub fn caused(cause: Option<FailureCause>, detail: String) -> Self {
        Self {
            cause,
            at: None,
            detail,
        }
    }

    /// An end whose cause is read from the error text `detail`.
    pub fn of_text(detail: String) -> Self {
        Self::caused(FailureCause::of_text(&detail), detail)
    }

    /// A connect that failed with `error`: the transport's own cause first, then its I/O kind;
    /// its words only when it has neither.
    pub fn of_connect(error: ConnectError) -> Self {
        Self {
            cause: error
                .cause
                .clone()
                .or_else(|| error.io_cause())
                .or_else(|| FailureCause::of_text(&error.text)),
            at: error.endpoint(),
            detail: error.text,
        }
    }

    /// The end as the tab shows it: the cause in plain words (the generic sentence of
    /// `fallback` when nothing names the cause) and the whole error for the detail window.
    pub fn failure(self, fallback: FailureReason) -> LinkFailure {
        let (reason, sentence) = match &self.cause {
            Some(cause) => (
                LinkFailure::reason_of(cause).unwrap_or(fallback),
                cause.sentence_at(self.at.as_ref()),
            ),
            None => (fallback, strings::failure_generic(fallback)),
        };
        LinkFailure {
            reason,
            sentence,
            detail: self.detail,
        }
    }
}

/// Why a file tab is down: one plain sentence for the status line and the whole error for the
/// detail window.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkFailure {
    reason: FailureReason,
    sentence: String,
    detail: String,
}

impl LinkFailure {
    /// The heading a cause stands under, when it is more specific than the kind of failure.
    fn reason_of(cause: &FailureCause) -> Option<FailureReason> {
        match cause {
            FailureCause::TimedOut => Some(FailureReason::TimedOut),
            FailureCause::SignInFailed => Some(FailureReason::SignInFailed),
            FailureCause::HostKeyRejected | FailureCause::CertificateUntrusted => {
                Some(FailureReason::Untrusted)
            }
            _ => None,
        }
    }

    pub fn sentence(&self) -> &str {
        &self.sentence
    }

    pub fn detail(&self) -> &str {
        &self.detail
    }

    /// What `Details` hands the failure window.
    pub fn report(&self) -> FailureReport {
        FailureReport::new(self.reason, self.detail.clone()).with_short(self.sentence.clone())
    }
}

/// Hears each connect attempt of a tab as it starts and each pause before the next.
pub type AttemptReport = Box<dyn FnMut(AttemptEvent) + Send>;

/// Connects one tab's server, again on every reconnect (see the module docs).
pub trait FileConnect: Send + Sync {
    /// Connects and returns the link, making the session's connect attempts and telling
    /// `report` about each. `queue` is the tab's queue from its first connection on: register
    /// the backend on it, so failed jobs resume over the new connection; `None` the first time
    /// (create one, `TransferQueue::current()`). The error is the text to show.
    fn connect(
        &self,
        queue: Option<TransferQueue>,
        report: AttemptReport,
    ) -> BoxFuture<'static, Result<Link, ConnectError>>;
}

/// A task of a connection, aborted when dropped.
pub struct Spawned(tokio::task::AbortHandle);

impl Spawned {
    pub fn new<T>(task: &tokio::task::JoinHandle<T>) -> Self {
        Self(task.abort_handle())
    }
}

impl Drop for Spawned {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// A value handed over once inside a (cloneable) message; what nobody takes is dropped with
/// the last clone.
pub struct Handoff<T>(Arc<Mutex<Option<T>>>);

impl<T> Handoff<T> {
    pub fn new(value: T) -> Self {
        Self(Arc::new(Mutex::new(Some(value))))
    }

    pub fn take(&self) -> Option<T> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).take()
    }
}

impl<T> Clone for Handoff<T> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<T> fmt::Debug for Handoff<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Handoff")
    }
}

/// What the connection tasks report. Routed by `App::update` to [`FileSessions::update`].
#[derive(Clone, Debug)]
pub enum Message {
    /// The connect of `tab`'s connection number `generation` reports an attempt that starts, or
    /// the pause before the next.
    Attempt {
        tab: TabId,
        generation: u64,
        event: AttemptEvent,
    },
    /// The connect of `tab`'s connection number `generation` finished.
    Connected {
        tab: TabId,
        generation: u64,
        link: Handoff<Result<Link, ConnectError>>,
    },
    /// That connection ended by itself.
    Ended {
        tab: TabId,
        generation: u64,
        failure: LinkFailure,
    },
}

/// What a tab connects, for reading it again on a reconnect.
pub enum Origin {
    /// An SFTP or SCP session (`spec.files`).
    Ssh(Box<ConnectSpec>),
    /// An FTP or FTPS session.
    Ftp(Box<ConnectSpec>),
}

impl Origin {
    pub fn spec(&self) -> &ConnectSpec {
        match self {
            Self::Ssh(spec) | Self::Ftp(spec) => spec,
        }
    }

    fn spec_mut(&mut self) -> &mut ConnectSpec {
        match self {
            Self::Ssh(spec) | Self::Ftp(spec) => spec,
        }
    }
}

/// What opening a file-manager tab needs (see the module docs).
pub struct OpenRequest {
    pub title: String,
    /// The key the tab carries for a layout restore (a session key, never a credential).
    pub key: String,
    /// `user@host:port`, shown in the status line.
    pub endpoint: String,
    /// "SFTP", "SCP", "FTP", "FTPS": what the status line calls the connection.
    pub protocol: &'static str,
    pub rule: Option<TitleRule>,
    pub origin: Origin,
    pub recipe: Arc<dyn FileConnect>,
    /// Connect in this tab (a restored placeholder, or the session's own tab) when it can hold
    /// the browser; otherwise a new tab opens.
    pub tab: Option<TabId>,
}

/// What opening a tab asks the app to run.
#[must_use]
pub struct Opened {
    pub task: Task<Message>,
    pub windows: Task<window_modes::Message>,
}

impl Opened {
    fn none() -> Self {
        Self {
            task: Task::none(),
            windows: Task::none(),
        }
    }
}

struct Record {
    origin: Origin,
    recipe: Arc<dyn FileConnect>,
}

/// The file-manager tab registry. See the module docs.
pub struct FileSessions {
    hub: mpsc::UnboundedSender<Message>,
    /// Taken by the first connect, which starts the task that reads it.
    hub_rx: Option<mpsc::UnboundedReceiver<Message>>,
    tabs: BTreeMap<TabId, Record>,
    /// This computer, for the local panes.
    local: Arc<dyn LocalFs>,
    /// Where the local panes start; the home folder when `None`.
    local_start: Option<PathBuf>,
    /// Where the tabs keep the files they download to open.
    cache: FileCache,
    /// The sizes every tab's browser is drawn with, shared with the app.
    splits: FileSplits,
    /// FTPS certificate trust of every FTP tab, made on first use ([`Self::ftp_trust`]).
    ftp_trust: Option<Arc<transitus_ftp::CertificateTrust>>,
}

impl Default for FileSessions {
    fn default() -> Self {
        let (hub, rx) = mpsc::unbounded_channel();
        Self {
            hub,
            hub_rx: Some(rx),
            tabs: BTreeMap::new(),
            local: Arc::new(OsFs),
            local_start: None,
            cache: FileCache::unset(),
            splits: FileSplits::default(),
            ftp_trust: None,
        }
    }
}

impl fmt::Debug for FileSessions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FileSessions")
            .field("tabs", &self.tabs.len())
            .finish_non_exhaustive()
    }
}

impl FileSessions {
    /// The tabs opened from now on keep the files they download to open in `cache`; the folder
    /// of a tab goes with the tab.
    pub fn use_cache(&mut self, cache: FileCache) {
        self.cache = cache;
    }

    /// The tabs opened from now on are sized by `splits` (the saved sizes, shared with the SFTP
    /// drawers); a resize in one shows in all.
    pub fn use_splits(&mut self, splits: FileSplits) {
        self.splits = splits;
    }

    /// The hub's receiver, for tests that deliver connection reports without iced.
    #[cfg(test)]
    pub fn take_hub(&mut self) -> mpsc::UnboundedReceiver<Message> {
        self.hub_rx.take().expect("the hub is read once")
    }

    /// Tests: local panes start in `start`.
    #[cfg(test)]
    pub fn start_local_panes_in(&mut self, start: &std::path::Path) {
        self.local_start = Some(start.to_owned());
    }

    /// Opens the tab of a resolved file session, SFTP, SCP or FTP (see the module docs); a
    /// session that cannot be dialled shows a notice instead.
    pub fn open_file_session(
        &mut self,
        open: FileOpen,
        sessions: &mut Sessions,
        windows: &mut WindowModes,
    ) -> Opened {
        let FileOpen { spec, tab } = open;
        let Some((protocol, recipe, origin)) = self.recipe(spec, sessions) else {
            return Opened::none();
        };
        let spec = origin.spec();
        let request = OpenRequest {
            title: spec.title.clone(),
            key: spec.key.to_string(),
            endpoint: spec.endpoint(),
            protocol,
            rule: Some(TitleRule::new(
                &spec.terminal.tab_title,
                &TabTitle::default(),
                spec.title_context(),
            )),
            origin,
            recipe,
            tab,
        };
        self.open(request, windows)
    }

    /// What connects `spec`, its status line name and its origin; a session that cannot be
    /// dialled shows a notice instead.
    fn recipe(
        &mut self,
        spec: ConnectSpec,
        sessions: &mut Sessions,
    ) -> Option<(&'static str, Arc<dyn FileConnect>, Origin)> {
        let built = match spec.files {
            Some(FileProtocol::Ftp) => {
                let trust = self.ftp_trust(sessions);
                ftp::FtpFiles::new(&spec, sessions, trust).map(|recipe| {
                    let label = recipe.label();
                    let origin = Origin::Ftp(Box::new(spec));
                    (label, Arc::new(recipe) as Arc<dyn FileConnect>, origin)
                })
            }
            _ => ssh::SshFiles::new(&spec, sessions).map(|recipe| {
                let label = recipe.label();
                let origin = Origin::Ssh(Box::new(spec));
                (label, Arc::new(recipe) as Arc<dyn FileConnect>, origin)
            }),
        };
        built.map_err(|notice| sessions.notify(notice)).ok()
    }

    /// Opens a file-manager tab (or connects the tab named in the request) and starts its
    /// connection.
    pub fn open(&mut self, request: OpenRequest, windows: &mut WindowModes) -> Opened {
        let OpenRequest {
            title,
            key,
            endpoint,
            protocol,
            rule,
            origin,
            recipe,
            tab,
        } = request;
        let fresh = || {
            Content::Files(Box::new(
                FilesTab::new(
                    &endpoint,
                    protocol,
                    self.local.clone(),
                    self.local_start.clone(),
                )
                .with_cache(self.cache.clone())
                .with_splits(self.splits.clone()),
            ))
        };
        let reused = tab.filter(|&tab| match windows.files_tab_mut(tab) {
            Some(files) => {
                files.retarget(&endpoint, protocol);
                true
            }
            None => windows.replace_placeholder(tab, fresh()),
        });
        let (tab, window_task) = match reused {
            Some(tab) => (tab, Task::none()),
            None => {
                let (placement, task) = windows.open_session(title, Some(key), fresh());
                (placement.tab, task)
            }
        };
        if let Some(rule) = rule {
            windows.set_tab_title_rule(tab, rule);
        }
        self.tabs.insert(tab, Record { origin, recipe });
        Opened {
            task: self.start(tab, windows),
            windows: window_task,
        }
    }

    /// Starts a connection for `tab` with its recipe, replacing the one it has.
    fn start(&mut self, tab: TabId, windows: &mut WindowModes) -> Task<Message> {
        let Some(recipe) = self.tabs.get(&tab).map(|record| record.recipe.clone()) else {
            return Task::none();
        };
        let Some(files) = windows.files_tab_mut(tab) else {
            return Task::none();
        };
        let (generation, queue) = files.begin();
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            files.down(
                LinkEnd::of_text(strings::SESSION_NO_RUNTIME.to_owned())
                    .failure(FailureReason::NotStarted),
            );
            return Task::none();
        };
        let hub = self.hub.clone();
        let attempts = hub.clone();
        let report: AttemptReport = Box::new(move |event| {
            let _ = attempts.send(Message::Attempt {
                tab,
                generation,
                event,
            });
        });
        let connect = runtime.spawn(async move {
            let result = recipe.connect(queue, report).await;
            let _ = hub.send(Message::Connected {
                tab,
                generation,
                link: Handoff::new(result),
            });
        });
        files.keep(Spawned::new(&connect));
        self.listen()
    }

    /// The task reading the hub, started once (by the first connect).
    fn listen(&mut self) -> Task<Message> {
        match self.hub_rx.take() {
            Some(rx) => Task::run(
                iced::futures::stream::unfold(rx, |mut rx| async move {
                    let message = rx.recv().await?;
                    Some((message, rx))
                }),
                std::convert::identity,
            ),
            None => Task::none(),
        }
    }

    /// Hands a connection report to its tab, wherever the tab is now; reports of a closed tab
    /// or an older connection are dropped (a link nobody takes closes).
    pub fn update(
        &mut self,
        message: Message,
        windows: &mut WindowModes,
    ) -> Task<window_modes::Message> {
        match message {
            Message::Attempt {
                tab,
                generation,
                event,
            } => {
                if let Some(files) = windows
                    .files_tab_mut(tab)
                    .filter(|files| files.generation() == generation)
                {
                    files.attempted(event, std::time::Instant::now());
                }
                Task::none()
            }
            Message::Connected {
                tab,
                generation,
                link,
            } => {
                let Some(result) = link.take() else {
                    return Task::none();
                };
                let window = windows.find_tab(tab);
                let Some(files) = windows
                    .files_tab_mut(tab)
                    .filter(|files| files.generation() == generation)
                else {
                    return Task::none();
                };
                match result {
                    Ok(mut link) => {
                        let ended =
                            std::mem::replace(&mut link.ended, Box::pin(std::future::pending()));
                        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
                            let hub = self.hub.clone();
                            let watch = runtime.spawn(async move {
                                let failure = ended.await.failure(FailureReason::ConnectionLost);
                                let _ = hub.send(Message::Ended {
                                    tab,
                                    generation,
                                    failure,
                                });
                            });
                            files.keep(Spawned::new(&watch));
                        }
                        let task = files.connected(link);
                        window.map_or_else(Task::none, |window| route(window, task))
                    }
                    Err(error) => {
                        files
                            .down(LinkEnd::of_connect(error).failure(FailureReason::ConnectFailed));
                        Task::none()
                    }
                }
            }
            Message::Ended {
                tab,
                generation,
                failure,
            } => {
                if let Some(files) = windows
                    .files_tab_mut(tab)
                    .filter(|files| files.generation() == generation)
                {
                    files.down(failure);
                }
                Task::none()
            }
        }
    }

    /// What file-manager tab `tab` connected with.
    pub fn spec(&self, tab: TabId) -> Option<&ConnectSpec> {
        self.tabs.get(&tab).map(|record| record.origin.spec())
    }

    /// Whether `tab` is a file-manager tab of this registry.
    pub fn contains(&self, tab: TabId) -> bool {
        self.tabs.contains_key(&tab)
    }

    /// The connection state of file-manager tab `tab`.
    pub fn state(&self, windows: &WindowModes, tab: TabId) -> Option<ConnState> {
        windows.files_tab(tab).map(FilesTab::conn_state)
    }

    /// Whether the tab menu offers Disconnect: the tab is connected or connecting.
    pub fn can_disconnect(&self, windows: &WindowModes, tab: TabId) -> bool {
        self.contains(tab)
            && matches!(
                self.state(windows, tab),
                Some(ConnState::Live | ConnState::Connecting)
            )
    }

    /// Whether the tab menu offers Reconnect: the tab is connected or down.
    pub fn can_reconnect(&self, windows: &WindowModes, tab: TabId) -> bool {
        self.contains(tab)
            && matches!(
                self.state(windows, tab),
                Some(ConnState::Live | ConnState::Down)
            )
    }

    /// Ends `tab`'s connection; the tab, its panes and its transfers stay.
    pub fn disconnect(&mut self, tab: TabId, windows: &mut WindowModes) {
        if let Some(files) = windows.files_tab_mut(tab) {
            files.disconnect();
        }
    }

    /// Connects `tab` again into the same tab. A saved session is read again first, so edits
    /// since the tab opened apply; one that can no longer be connected leaves the tab as it is,
    /// with a notice.
    pub fn reconnect(
        &mut self,
        tab: TabId,
        sessions: &mut Sessions,
        effective: &EffectiveSettings,
        locked: &LockedFields,
        windows: &mut WindowModes,
    ) -> Task<Message> {
        let Some(record) = self.tabs.get(&tab) else {
            return Task::none();
        };
        let Some(spec) = sessions.spec_again(record.origin.spec(), effective, locked) else {
            return Task::none();
        };
        let Some((protocol, recipe, origin)) = self.recipe(spec, sessions) else {
            return Task::none();
        };
        if let Some(files) = windows.files_tab_mut(tab) {
            files.retarget(&origin.spec().endpoint(), protocol);
        }
        if let Some(record) = self.tabs.get_mut(&tab) {
            record.recipe = recipe;
            record.origin = origin;
        }
        self.start(tab, windows)
    }

    /// Makes file tab `tab` the tab of saved session `id` named `title` without reconnecting:
    /// its reconnects read the stored session. Returns whether `tab` is a file tab.
    pub fn rebind(&mut self, tab: TabId, id: SessionId, title: &str) -> bool {
        let Some(record) = self.tabs.get_mut(&tab) else {
            return false;
        };
        record.origin.spec_mut().rebind(id, title);
        true
    }

    /// A tab closed (any path; the tab itself already cancelled its transfers and closes its
    /// connection): forgets its record. Per-tab cleanup beyond the tab belongs here.
    pub fn tab_closed(&mut self, tab: TabId) {
        self.tabs.remove(&tab);
    }

    /// The specs of the tabs still connecting, for the status marks of tabs a prompt waits on.
    pub fn connecting<'a>(
        &'a self,
        windows: &'a WindowModes,
    ) -> impl Iterator<Item = (TabId, &'a ConnectSpec)> + 'a {
        self.tabs.iter().filter_map(move |(tab, record)| {
            (self.state(windows, *tab) == Some(ConnState::Connecting))
                .then_some((*tab, record.origin.spec()))
        })
    }

    /// The browsers' timer, drag release and file-drop listeners, for every window's tabs.
    pub fn subscription(&self, windows: &WindowModes) -> Subscription<FromWindow<HostEvent>> {
        HostEvent::subscription(
            windows
                .files_tabs()
                .filter_map(|(_, files)| files.browser()),
        )
    }

    /// Delivers a shared event: the timer and a release to every tab, a file dropped on
    /// `window` to the tab that takes drops there ([`Self::drop_target`]).
    pub fn host_event(
        &mut self,
        window: Option<window::Id>,
        event: HostEvent,
        windows: &mut WindowModes,
    ) -> Task<window_modes::Message> {
        let targets: Vec<TabId> = match &event {
            HostEvent::FileDropped(_) => window
                .and_then(|window| self.drop_target(window, windows))
                .into_iter()
                .collect(),
            HostEvent::Tick | HostEvent::Released | HostEvent::ModifiersChanged(_) => {
                windows.files_tabs().map(|(tab, _)| tab).collect()
            }
        };
        let message = event.message();
        Task::batch(
            targets
                .into_iter()
                .map(|tab| self.deliver(tab, message.clone(), windows)),
        )
    }

    /// The tab that takes files dropped on `window`: the active tab of its focused tile when
    /// that is a file-manager tab, otherwise the newest one shown in a tile.
    pub fn drop_target(&self, window: window::Id, windows: &WindowModes) -> Option<TabId> {
        let workspace = windows.workspace(window)?;
        let mut open: Vec<TabId> = workspace
            .tabs()
            .filter(|tab| tab.content().files().is_some())
            .map(workspace::Tab::id)
            .collect();
        open.sort();
        let focused = workspace.active_tab().map(workspace::Tab::id);
        let visible: Vec<TabId> = workspace.visible_tabs().map(workspace::Tab::id).collect();
        pick_drop_target(&open, focused.as_ref(), |tab| visible.contains(tab)).copied()
    }

    fn deliver(
        &mut self,
        tab: TabId,
        message: file_browser::Message,
        windows: &mut WindowModes,
    ) -> Task<window_modes::Message> {
        let window = windows.find_tab(tab);
        match (window, windows.files_tab_mut(tab)) {
            (Some(window), Some(files)) => route(window, files.deliver(message)),
            _ => Task::none(),
        }
    }
}

/// A tab's task as the windows' message that brings its results back to the tab.
fn route(window: window::Id, task: Task<TabMessage>) -> Task<window_modes::Message> {
    task.map(move |message| {
        window_modes::Message::Workspace(window, workspace::Message::Files(message))
    })
}
