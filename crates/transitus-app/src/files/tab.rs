//! The file-manager tab ([`FilesTab`], a `Content::Files`): a status line for its connection
//! and the dual-pane browser of the session, with the browser's questions drawn over the tab.
//!
//! The tab owns what must outlive a connection: the browser (both panes) and its transfer
//! queue. A connection ([`Link`]) comes and goes: on a reconnect the browser is pointed at the
//! new one ([`FileBrowser::rebind`]) and the queue gets the new connection's backend, so a job
//! that failed when the old connection ended resumes from the part it kept. Dropping the tab
//! (any close path) cancels its transfers, removes their temporary files and then closes the
//! connection, on a background task bounded by [`CLOSE_WAIT`].

use std::any::Any;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use iced::widget::{column, container, row, space, text};
use iced::{Alignment, Element, Length, Task};
use transitus_proto::attempts::{Attempt, AttemptEvent, Retrying};
use transitus_ssh::transfer::TransferQueue;
use transitus_ssh::transfer::paths::display_safe;

use super::{Link, LinkFailure, Spawned};
use crate::dialogs::popup;
use crate::file_browser::{
    self, Arrangement, BrowserSpec, FileBrowser, FileCache, FileSplits, LocalFs,
};
use crate::session::connect::ConnectionState;
use crate::session::status_bar::SessionDetails;
use crate::strings;
use crate::style;
use crate::viewer::ViewerRequest;
use crate::widgets::failure_panel::FailureReport;
use crate::widgets::ui::ButtonKind;
use crate::workspace::ConnState;

static NEXT_TAB: AtomicU64 = AtomicU64::new(1);

/// How long a closed tab waits for its cancelled transfers to stop, and then for their
/// temporary files to be removed, before its connection closes anyway.
pub const CLOSE_WAIT: Duration = Duration::from_secs(10);

/// Where the tab's connection is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Status {
    Connecting,
    Connected,
    /// Not connected: closed by the user (`None`), failed to connect or lost, with the reason.
    Down(Option<LinkFailure>),
}

/// A message of one tab: the browser's, or a button of the status line.
#[derive(Clone, Debug)]
pub struct TabMessage {
    tab: u64,
    input: Input,
}

#[derive(Clone, Debug)]
enum Input {
    Browser(file_browser::Message),
    Reconnect,
    /// `Details` on the status line, with the failure to show.
    Details(FailureReport),
}

impl TabMessage {
    /// The id of the tab ([`FilesTab::id`]) the message is for.
    pub fn tab(&self) -> u64 {
        self.tab
    }

    /// Whether this is the status line's Reconnect, which the host carries out like the tab
    /// menu's.
    pub fn is_reconnect(&self) -> bool {
        matches!(self.input, Input::Reconnect)
    }

    /// The failure the status line's Details asks the host to show, if this message is that ask.
    pub fn failure_report(&self) -> Option<&FailureReport> {
        match &self.input {
            Input::Details(report) => Some(report),
            _ => None,
        }
    }

    /// Whether a resize of the browser's areas is over: the host saves the sizes.
    pub fn resize_finished(&self) -> bool {
        matches!(&self.input, Input::Browser(message) if message.resize_finished())
    }

    /// The file the browser asks the host to show in the viewer, if this message is that ask.
    pub fn view_request(&self) -> Option<ViewerRequest> {
        match &self.input {
            Input::Browser(file_browser::Message::ViewReady { path, title }) => {
                Some(ViewerRequest::Open {
                    path: path.clone(),
                    title: title.clone(),
                })
            }
            _ => None,
        }
    }

    /// Whether the user is working in the tab (a press, typing, or a question that puts the
    /// cursor in a field), which takes the keyboard from a focused panel.
    pub fn claims_keyboard(&self) -> bool {
        use file_browser::Message as M;
        match &self.input {
            Input::Browser(message) => {
                message.claims_keyboard()
                    || matches!(
                        message,
                        M::Pressed(..)
                            | M::Activated(..)
                            | M::ContextOpen(..)
                            | M::PathEdited(..)
                            | M::EditEdited(_)
                            | M::ChmodEdited(_)
                            | M::Resized(..)
                    )
            }
            Input::Reconnect | Input::Details(_) => true,
        }
    }

    /// The browser message, for routing a host event to a tab.
    pub fn browser(tab: u64, message: file_browser::Message) -> Self {
        Self {
            tab,
            input: Input::Browser(message),
        }
    }

    /// The status line's Reconnect of tab `tab`.
    pub fn reconnect(tab: u64) -> Self {
        Self {
            tab,
            input: Input::Reconnect,
        }
    }
}

/// One file-manager tab. See the module docs.
pub struct FilesTab {
    id: u64,
    /// `user@host:port`, as shown.
    endpoint: String,
    /// "SFTP", "SCP", ...: what the status line names.
    protocol: &'static str,
    status: Status,
    /// The attempt the connect in progress makes.
    attempt: Option<Attempt>,
    /// The pause after a failed attempt of the connect in progress, and when it began.
    retrying: Option<(Retrying, Instant)>,
    /// Numbers the connections of the tab; reports of older ones are ignored.
    generation: u64,
    /// Standing warnings of the current connection.
    warnings: Vec<String>,
    /// The server identity fingerprint of the latest connection, kept while the tab is down and
    /// replaced by the next connect.
    identity: Option<String>,
    local: Arc<dyn LocalFs>,
    /// Where the local pane starts; the home folder when `None`.
    local_start: Option<PathBuf>,
    /// Where the browser keeps the files it downloads to open.
    cache: FileCache,
    /// The sizes every file-manager tab's browser is drawn with.
    splits: FileSplits,
    /// Created by the first connection, kept across reconnects.
    browser: Option<FileBrowser>,
    queue: Option<TransferQueue>,
    /// Holds the current connection open.
    connection: Option<Box<dyn Any + Send + Sync>>,
    /// The connect and watch tasks of the current connection; aborted with it.
    tasks: Vec<Spawned>,
}

impl FilesTab {
    /// A tab that is about to connect to `endpoint` over `protocol`; this computer is `local`.
    pub fn new(
        endpoint: &str,
        protocol: &'static str,
        local: Arc<dyn LocalFs>,
        local_start: Option<PathBuf>,
    ) -> Self {
        Self {
            id: NEXT_TAB.fetch_add(1, Ordering::Relaxed),
            endpoint: display_safe(endpoint),
            protocol,
            status: Status::Connecting,
            attempt: None,
            retrying: None,
            generation: 0,
            warnings: Vec::new(),
            identity: None,
            local,
            local_start,
            cache: FileCache::unset(),
            splits: FileSplits::default(),
            browser: None,
            queue: None,
            connection: None,
            tasks: Vec::new(),
        }
    }

    /// The browser keeps the files it downloads to open in `cache`; its folder goes with the
    /// tab.
    #[must_use]
    pub fn with_cache(mut self, cache: FileCache) -> Self {
        self.cache = cache;
        self
    }

    /// The browser is drawn with `splits`, the sizes the host shares with its other browsers.
    #[must_use]
    pub fn with_splits(mut self, splits: FileSplits) -> Self {
        self.splits = splits;
        self
    }

    /// The sizes the tab's browser is drawn with.
    pub fn splits(&self) -> &FileSplits {
        &self.splits
    }

    /// Identifies the tab's messages and widgets for its whole life.
    pub fn id(&self) -> u64 {
        self.id
    }

    /// The tab connects to `endpoint` over `protocol` from now on (a reconnect read the saved
    /// session again).
    pub fn retarget(&mut self, endpoint: &str, protocol: &'static str) {
        self.endpoint = display_safe(endpoint);
        self.protocol = protocol;
    }

    pub fn status(&self) -> &Status {
        &self.status
    }

    /// The status for the tab's status mark.
    pub fn conn_state(&self) -> ConnState {
        match self.status {
            Status::Connecting => ConnState::Connecting,
            Status::Connected => ConnState::Live,
            Status::Down(_) => ConnState::Down,
        }
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn browser(&self) -> Option<&FileBrowser> {
        self.browser.as_ref()
    }

    /// Whether a transfer is queued, running or stopping.
    pub fn has_unfinished_transfers(&self) -> bool {
        self.queue
            .as_ref()
            .is_some_and(TransferQueue::has_unfinished)
    }

    /// The standing warnings of the current connection, listed by the status bar pill.
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }

    /// The fingerprint of the server identity (SSH host key or FTPS certificate) of the latest
    /// connection, if it has one.
    pub fn identity(&self) -> Option<&str> {
        self.identity.as_deref()
    }

    /// What the tab says about itself in the details window: the status line, the connection
    /// and security facts, and the standing warnings.
    pub fn details(&self) -> SessionDetails {
        let (transport, identity_label) = match self.protocol {
            strings::FILES_SFTP | strings::FILES_SCP => (
                strings::SESSION_DETAIL_TRANSPORT_SSH,
                strings::SESSION_DETAIL_HOST_KEY_FINGERPRINT,
            ),
            strings::FILES_FTPS => (
                strings::SESSION_DETAIL_TRANSPORT_TLS,
                strings::SESSION_DETAIL_CERTIFICATE_FINGERPRINT,
            ),
            _ => (
                strings::SESSION_DETAIL_UNENCRYPTED,
                strings::SESSION_DETAIL_CERTIFICATE_FINGERPRINT,
            ),
        };
        let state = match &self.status {
            Status::Connecting => strings::connection_state_label(&ConnectionState::Connecting),
            Status::Connected => strings::connection_state_label(&ConnectionState::Connected),
            Status::Down(_) => strings::SESSION_DETAIL_STATE_DISCONNECTED.to_owned(),
        };
        SessionDetails::new(self.status_words())
            .section(
                strings::SESSION_DETAILS_CONNECTION,
                [
                    (
                        strings::SESSION_DETAIL_PROTOCOL,
                        Some(self.protocol.to_owned()),
                    ),
                    (
                        strings::SESSION_DETAIL_ENDPOINT,
                        Some(self.endpoint.clone()),
                    ),
                    (strings::SESSION_DETAIL_STATE, Some(state)),
                ],
            )
            .section(
                strings::SESSION_DETAILS_SECURITY,
                [
                    (
                        strings::SESSION_DETAIL_TRANSPORT,
                        Some(transport.to_owned()),
                    ),
                    (identity_label, self.identity().map(str::to_owned)),
                ],
            )
            .warnings(self.warnings.iter().cloned())
    }

    #[cfg(test)]
    pub fn set_warnings(&mut self, warnings: Vec<String>) {
        self.warnings = warnings;
    }

    /// Ends the current connection (if any) and starts counting a new one: the generation the
    /// connect reports with, and the queue it registers its backend on (`None` before the
    /// first connection).
    pub fn begin(&mut self) -> (u64, Option<TransferQueue>) {
        self.drop_connection();
        self.status = Status::Connecting;
        self.attempt = None;
        self.retrying = None;
        (self.generation, self.queue.clone())
    }

    /// The connect of the current generation starts `attempt`.
    pub fn attempt(&mut self, attempt: Attempt) {
        self.attempt = Some(attempt);
        self.retrying = None;
    }

    /// The connect of the current generation reported `event` at `at`.
    pub fn attempted(&mut self, event: AttemptEvent, at: Instant) {
        match event {
            AttemptEvent::Begin(attempt) => self.attempt(attempt),
            AttemptEvent::Retry(retrying) => self.retrying = Some((retrying, at)),
        }
    }

    /// Keeps a task of the current connection, aborted when the connection ends.
    pub fn keep(&mut self, task: Spawned) {
        self.tasks.push(task);
    }

    /// The connect of the current generation succeeded: the browser opens on the first
    /// connection and is pointed at `link` on later ones. The task loads the panes.
    pub fn connected(&mut self, link: Link) -> Task<TabMessage> {
        let Link {
            queue,
            remote,
            warnings,
            identity,
            connection,
            ..
        } = link;
        self.status = Status::Connected;
        self.warnings = warnings;
        self.identity = identity;
        self.connection = Some(connection);
        let task = match &mut self.browser {
            Some(browser) => browser.rebind(remote),
            None => {
                self.queue = Some(queue.clone());
                let (browser, load) = FileBrowser::open(BrowserSpec {
                    scope: format!("files-{}", self.id),
                    remote,
                    queue,
                    local: self.local.clone(),
                    local_start: self.local_start.clone(),
                });
                self.browser = Some(
                    browser
                        .with_cache(&self.cache)
                        .with_server_name(&self.endpoint)
                        .arranged(Arrangement::Stacked, &self.splits),
                );
                load
            }
        };
        let id = self.id;
        task.map(move |message| TabMessage::browser(id, message))
    }

    /// The connect of the current generation failed, or its connection ended by itself.
    pub fn down(&mut self, failure: LinkFailure) {
        self.drop_connection();
        self.status = Status::Down(Some(failure));
    }

    /// The status line's `Details` while the tab is down with a failure.
    pub fn details_message(&self) -> Option<TabMessage> {
        match &self.status {
            Status::Down(Some(failure)) => Some(TabMessage {
                tab: self.id,
                input: Input::Details(failure.report()),
            }),
            _ => None,
        }
    }

    /// The user ended the connection; the tab and its transfers stay.
    pub fn disconnect(&mut self) {
        self.drop_connection();
        self.status = Status::Down(None);
    }

    /// Closes the current connection: its tasks stop and reports of it are ignored from now on.
    /// Its running transfers fail and keep what they wrote, for a resume after a reconnect.
    fn drop_connection(&mut self) {
        self.generation += 1;
        self.tasks.clear();
        self.connection = None;
        self.warnings.clear();
    }

    /// Hands a message to the browser; the status line's Reconnect is the host's.
    pub fn update(&mut self, message: TabMessage) -> Task<TabMessage> {
        let (Input::Browser(message), Some(browser)) = (message.input, &mut self.browser) else {
            return Task::none();
        };
        let id = self.id;
        browser
            .update(message)
            .map(move |message| TabMessage::browser(id, message))
    }

    /// The tab body: the status line, then the browser with its question over it.
    pub fn view(&self) -> Element<'_, TabMessage> {
        let id = self.id;
        let route = move |message| TabMessage::browser(id, message);
        let body: Element<'_, TabMessage> = match &self.browser {
            Some(browser) => {
                let base = browser.view().map(route);
                match browser.popup() {
                    Some(question) => popup::over(base, question.map(route).in_tab()),
                    None => base,
                }
            }
            None => container(text(self.status_words()).size(style::TEXT_BASE))
                .center(Length::Fill)
                .into(),
        };
        column![self.status_line(), body]
            .height(Length::Fill)
            .into()
    }

    /// What the status line says about the connection.
    pub fn status_words(&self) -> String {
        self.status_words_at(Instant::now())
    }

    /// [`status_words`](Self::status_words) as they read at `now`, which a pause between connect
    /// attempts counts down against.
    pub fn status_words_at(&self, now: Instant) -> String {
        match &self.status {
            Status::Connecting => match (&self.retrying, self.attempt) {
                (Some((retrying, since)), _) => strings::files_retrying(
                    &self.endpoint,
                    retrying.failed,
                    retrying.of,
                    retrying
                        .after
                        .saturating_sub(now.saturating_duration_since(*since)),
                ),
                (None, Some(Attempt { attempt, of, .. })) if of > 1 => {
                    strings::files_connecting_attempt(&self.endpoint, attempt, of)
                }
                _ => strings::files_connecting(&self.endpoint),
            },
            Status::Connected => strings::files_connected(self.protocol, &self.endpoint),
            Status::Down(None) => strings::files_disconnected(&self.endpoint),
            Status::Down(Some(failure)) => {
                strings::files_down(&self.endpoint, &display_safe(failure.sentence()))
            }
        }
    }

    fn status_line(&self) -> Element<'_, TabMessage> {
        let mut summary = row![
            text(self.status_words()).size(style::TEXT_BASE),
            space::horizontal()
        ]
        .spacing(8)
        .align_y(Alignment::Center);
        if matches!(self.status, Status::Down(_)) {
            if let Some(details) = self.details_message() {
                summary = summary.push(
                    ButtonKind::Secondary
                        .compact(strings::FAILURE_DETAILS)
                        .on_press(details),
                );
            }
            summary = summary.push(
                ButtonKind::Primary
                    .compact(strings::FILES_RECONNECT)
                    .on_press(TabMessage::reconnect(self.id)),
            );
        }
        container(summary)
            .padding([2, 8])
            .width(Length::Fill)
            .style(style::panel)
            .into()
    }

    /// Hands a host event's message (timer, drag release, file drop) to the browser.
    pub fn deliver(&mut self, message: file_browser::Message) -> Task<TabMessage> {
        self.update(TabMessage::browser(self.id, message))
    }

    #[cfg(test)]
    pub(crate) fn browser_mut(&mut self) -> Option<&mut FileBrowser> {
        self.browser.as_mut()
    }

    #[cfg(test)]
    pub(crate) fn queue(&self) -> Option<&TransferQueue> {
        self.queue.as_ref()
    }
}

impl Drop for FilesTab {
    /// Cancels the transfers now; removing their temporary files and closing the connection
    /// happen on a background task, in that order, so the server's files can go too.
    fn drop(&mut self) {
        self.tasks.clear();
        let finish = self
            .browser
            .as_ref()
            .map(|browser| browser.shut_down(CLOSE_WAIT));
        let connection = self.connection.take();
        if let (Some(finish), Ok(runtime)) = (finish, tokio::runtime::Handle::try_current()) {
            runtime.spawn(async move {
                finish.await;
                drop(connection);
            });
        }
    }
}
