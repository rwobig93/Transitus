//! The GUI's side of the automation API: [`GuiHost`] implements [`Host`] for any caller
//! thread (a script run, the JSON-RPC server) by sending each operation to the UI thread as
//! a [`HostCall`], where [`HostCall::answer`] runs it against the same registries the user's
//! clicks go through: the `Sessions` for terminal tabs, the RDP and VNC registries for
//! remote display tabs. Vault reads need no UI state and run on the caller's thread; a script
//! secret an attended run needs while the vault is locked waits for the unlock dialog
//! (`UnlockHub`).

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::{mpsc, oneshot};
use transitus_cli::{
    AllowedScriptGrant, EntryScripts, SavedLogins, ScriptExport, ScriptImport, ScriptSecretCall,
    ScriptSecretDenial, ScriptSecretOutcome, StagedImport, VaultFieldRead, VaultTagWrite,
};
use transitus_core::broadcast::SendTarget;
use transitus_core::logging::Secret;
use transitus_core::model::{
    BroadcastGroup, ButtonBarId, CredentialRef, PortForwardSpec, ScriptIdentity, ScriptSecretName,
    SessionId,
};
use transitus_core::profiles::protocol::TagCredentials;
use transitus_core::storage::{Loaded, TypedStore};
use transitus_core::sync::MutexExt;
use transitus_script::api::{
    self, ApiError, BroadcastCaller, ButtonAnswers, CallOrigin, CommandOutput, ErrorKind,
    ExportJob, ExportWritten, Host, HostFuture, ImportJob, ImportReport, ProfileValidators,
    ReadTextSpec, RunCommandSpec, RunKey, RunUpdate, ScreenText, ScriptSecretAccess, SendResult,
    TabHolder, TabInfo, TabKind, TabState, TextPage, TextRows, UiAnswer, UiPrompt, VaultAccess,
    VaultMatch, WaitMatch, WaitPattern,
};
use transitus_script::host::{VaultRequest, VaultValues};
use transitus_ssh::profile::AlgorithmValidator;
use transitus_term::grid::{Grid, Row};
use transitus_term::scrollback::Scrollback;
use transitus_term::shell_capture::Completed;
use transitus_term::stored_rules::HighlightValidator;
use transitus_vault::{EntryKind, MAX_ALLOWED_SCRIPTS, SourceError, Vault, VaultError};

use super::Event;
use super::command::{CaptureStart, CommandRun, CommandTarget};
use super::holds::TabHolds;
use super::prompt::PromptId;
use super::run_board::RunBoard;
use super::triggers::{LinkPhase, TabLink};
use crate::files::{self, FilesTab};
use crate::panels::button_bar_panel::InvokeError;
use crate::panels::button_gate::Reason;
use crate::panels::command_panel::OpenTabs;
use crate::panels::send_sink::{ByteKeys, SendSink, SendTabs, TabKind as SendKind};
use crate::rdp_session::RdpSessions;
use crate::session::Sessions;
use crate::session::connect::ConnectionState;
use crate::session::forwards::{ActiveForwardInfo, ForwardControl, ForwardKey};
use crate::session::spec::SessionKey;
use crate::session::status_bar::Protocol;
use crate::session_lock::{Reader, UnlockHub, VaultSlot};
use crate::strings;
use crate::vnc::Reply;
use crate::vnc::tab::{self as vnc_tab, VncTab};
use crate::window_modes::WindowModes;
use crate::workspace::{Content, TabId};

/// How often a wait-for looks at the tab's text again.
const WAIT_POLL: Duration = Duration::from_millis(100);
/// Scrollback lines a wait-for searches besides the screen, so output that scrolled past
/// between two looks is still found.
const WAIT_SCROLLBACK: usize = 200;
/// Backups of the broadcast group store opened for reading.
const STORE_BACKUPS: usize = 3;

/// Where the answer to a [`HostCall`] goes.
pub type Answer<T> = Reply<Result<T, ApiError>>;

/// Bytes going to a tab; they may be a secret, so `Debug` shows only the length.
#[derive(Clone)]
pub struct Bytes(pub Vec<u8>);

impl fmt::Debug for Bytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "<{} bytes>", self.0.len())
    }
}

/// One live operation for the UI thread, with where its answer goes.
#[derive(Clone, Debug)]
pub enum HostCall {
    Tabs(Answer<Vec<TabInfo>>),
    /// Answered by the app after it opened the session's tab, see `Automation::connected`.
    Connect(SessionId, Answer<TabInfo>),
    Disconnect(api::TabId, Answer<()>),
    /// The handle that changes the port forwards of an SSH tab's connection, or why the tab has
    /// none. The host future then talks to the forward driver without the UI thread.
    ForwardControl(api::TabId, Answer<ForwardControl>),
    Send(api::TabId, Bytes, Answer<SendResult>),
    Screen(api::TabId, Answer<ScreenText>),
    Scrollback(api::TabId, u32, Answer<Vec<String>>),
    /// A page of the tab's history and screen text; the answer holds terminal output.
    ReadText(api::TabId, ReadTextSpec, Answer<TextPage>),
    /// The recent scrollback and the screen as one text, for wait-for.
    Text(api::TabId, Answer<String>),
    /// Refused when the target reaches a local shell the caller may not reach.
    Broadcast(
        SendTarget<api::TabId>,
        Bytes,
        BroadcastCaller,
        Answer<Vec<api::TabId>>,
    ),
    /// Answered by the automation update, which holds the button bar panel; the button may type
    /// only the vault entries the caller's [`VaultAccess`] allows.
    InvokeButton(
        api::TabId,
        ButtonBarId,
        u32,
        ButtonAnswers,
        VaultAccess,
        Answer<()>,
    ),
    /// Makes the run the holder of the tabs it writes to. Answered by the automation update,
    /// which knows the runs; a run it does not know and a tab that cannot be held are left alone.
    Hold(RunKey, Vec<api::TabId>, Answer<()>),
    /// A script's question, answered by the user in a dialog the automation update queues.
    Ui(Box<UiCall>),
    /// The question `id` stopped waiting (cancelled, timed out, caller gone): its dialog goes.
    UiWithdrawn(PromptId),
    /// What `tabs.run_command` needs to know of a tab before it picks a mode.
    CommandTarget(api::TabId, Answer<CommandTarget>),
    /// Types a shell-mode command into its tab and starts capturing its output.
    CaptureStart(Box<CaptureStart>),
    /// Looks at a shell-mode capture: types its secret once asked, answers the output once the
    /// command finished.
    CaptureStatus(api::TabId, u64, Answer<Option<Completed>>),
    /// The call of a shell-mode capture stopped waiting: the capture goes.
    CaptureCancel(api::TabId, u64),
}

/// A script's question and where its answer goes.
#[derive(Clone, Debug)]
pub struct UiCall {
    pub id: PromptId,
    pub origin: CallOrigin,
    pub prompt: UiPrompt,
    pub reply: Answer<UiAnswer>,
}

/// The UI state a [`HostCall`] is answered from, borrowed from the app for one call.
pub struct Live<'a> {
    pub sessions: &'a mut Sessions,
    pub rdp: &'a mut RdpSessions,
    pub windows: &'a mut WindowModes,
    pub data_dir: Option<&'a Path>,
    pub holds: TabHolds,
}

impl HostCall {
    /// Runs the call and sends its answer. `Connect` is not answered here.
    pub fn answer(self, live: &mut Live<'_>) {
        match self {
            Self::Tabs(reply) => {
                reply.send(Ok(live.tabs()));
            }
            Self::Connect(_, reply) => {
                reply.send(Err(ApiError::new(
                    ErrorKind::Unavailable,
                    "connecting is handled by the app",
                )));
            }
            Self::InvokeButton(.., reply) => {
                reply.send(Err(ApiError::new(
                    ErrorKind::Unavailable,
                    "button bars are handled by the app",
                )));
            }
            Self::Hold(.., reply) => {
                reply.send(Err(ApiError::new(
                    ErrorKind::Unavailable,
                    "tab holds are handled by the app",
                )));
            }
            Self::Ui(call) => {
                call.reply.send(Err(ApiError::new(
                    ErrorKind::Unavailable,
                    "dialogs are handled by the app",
                )));
            }
            Self::UiWithdrawn(_) => {}
            Self::ForwardControl(tab, reply) => {
                reply.send(live.forward_control(tab));
            }
            Self::Disconnect(tab, reply) => {
                reply.send(live.disconnect(tab));
            }
            Self::Send(tab, bytes, reply) => {
                reply.send(live.send(tab, &bytes.0));
            }
            Self::Screen(tab, reply) => {
                reply.send(live.screen(tab));
            }
            Self::Scrollback(tab, lines, reply) => {
                reply.send(live.scrollback(tab, lines as usize));
            }
            Self::ReadText(tab, spec, reply) => {
                reply.send(live.read_text(tab, &spec));
            }
            Self::Text(tab, reply) => {
                reply.send(live.text(tab));
            }
            Self::Broadcast(target, bytes, caller, reply) => {
                reply.send(live.broadcast(&target, &bytes.0, &caller));
            }
            Self::CommandTarget(tab, reply) => {
                reply.send(live.command_target(tab));
            }
            Self::CaptureStart(start) => {
                let reply = start.reply.clone();
                reply.send(live.capture_start(*start));
            }
            Self::CaptureStatus(tab, id, reply) => {
                reply.send(live.capture_status(tab, id));
            }
            Self::CaptureCancel(tab, id) => live.capture_cancel(tab, id),
        }
    }
}

impl Live<'_> {
    /// Every open tab of every window, in window and tab order.
    pub fn tabs(&mut self) -> Vec<TabInfo> {
        let open = self.open_tabs();
        open.into_iter()
            .map(|(tab, session, title, kind)| TabInfo {
                id: api::TabId(tab.get()),
                session,
                title,
                kind,
                state: self.state(tab, kind),
                local_shell: kind == TabKind::Terminal && self.is_local_shell(tab),
            })
            .collect()
    }

    /// The open tabs of saved sessions with their connection state, for the session triggers.
    pub fn session_links(&mut self) -> Vec<TabLink> {
        let open = self.open_tabs();
        open.into_iter()
            .filter_map(|(tab, session, _, kind)| {
                Some(TabLink {
                    tab: api::TabId(tab.get()),
                    session: session?,
                    phase: LinkPhase::of(&self.state(tab, kind)),
                })
            })
            .collect()
    }

    /// Every tab that shows a session, with the saved session it was opened from, its title and
    /// what it shows.
    fn open_tabs(&self) -> Vec<(TabId, Option<SessionId>, String, TabKind)> {
        self.windows
            .workspaces()
            .flat_map(|(_, workspace)| workspace.tabs())
            .filter_map(|tab| {
                let kind = match tab.content() {
                    Content::Terminal(_) => TabKind::Terminal,
                    Content::RemoteDisplay(_) => TabKind::RemoteDisplay,
                    Content::Files(_) => TabKind::Files,
                    Content::Placeholder { .. } => return None,
                };
                let session = match tab.session().and_then(|key| key.parse().ok()) {
                    Some(SessionKey::Saved(id)) => Some(id),
                    _ => None,
                };
                Some((tab.id(), session, tab.title().to_owned(), kind))
            })
            .collect()
    }

    /// The tab with the API's id `tab`, and what it shows.
    fn find(&self, tab: api::TabId) -> Result<(TabId, TabKind), ApiError> {
        self.windows
            .workspaces()
            .flat_map(|(_, workspace)| workspace.tabs())
            .find(|open| open.id().get() == tab.0)
            .and_then(|open| match open.content() {
                Content::Terminal(_) => Some((open.id(), TabKind::Terminal)),
                Content::RemoteDisplay(_) => Some((open.id(), TabKind::RemoteDisplay)),
                Content::Files(_) => Some((open.id(), TabKind::Files)),
                Content::Placeholder { .. } => None,
            })
            .ok_or_else(|| ApiError::not_found(format!("no tab {}", tab.0)))
    }

    /// A terminal tab, or the error for a missing, remote display or file-manager tab.
    pub fn terminal(&self, tab: api::TabId) -> Result<TabId, ApiError> {
        match self.find(tab)? {
            (id, TabKind::Terminal) => Ok(id),
            (_, TabKind::RemoteDisplay) => Err(ApiError::invalid(
                "text operations do not apply to a remote display tab",
            )),
            (_, TabKind::Files) => Err(ApiError::invalid(
                "text operations do not apply to a file-manager tab",
            )),
        }
    }

    fn state(&mut self, tab: TabId, kind: TabKind) -> TabState {
        let terminal = match kind {
            TabKind::Terminal => self.sessions.state(tab),
            TabKind::RemoteDisplay => self.rdp.state(tab),
            TabKind::Files => return self.files_state(tab),
        };
        if let Some(state) = terminal {
            return match state {
                ConnectionState::Connecting => TabState::Connecting,
                ConnectionState::Connected => TabState::Connected,
                ConnectionState::Reconnecting => TabState::Reconnecting,
                ConnectionState::Disconnected(reason) => TabState::Disconnected {
                    reason: reason.text(),
                },
            };
        }
        match self
            .windows
            .display_tab_mut::<VncTab>(tab)
            .map(|(_, vnc)| vnc.state())
        {
            Some(vnc_tab::TabState::Connected) => TabState::Connected,
            Some(vnc_tab::TabState::Connecting) => TabState::Connecting,
            Some(vnc_tab::TabState::Reconnecting { .. }) => TabState::Reconnecting,
            Some(vnc_tab::TabState::Closed { error: Some(error) }) => TabState::Disconnected {
                reason: error.detail.clone(),
            },
            _ => TabState::Disconnected {
                reason: String::new(),
            },
        }
    }

    /// The connection state of file-manager tab `tab`.
    fn files_state(&self, tab: TabId) -> TabState {
        match self.windows.files_tab(tab).map(FilesTab::status) {
            Some(files::Status::Connecting) => TabState::Connecting,
            Some(files::Status::Connected) => TabState::Connected,
            Some(files::Status::Down(reason)) => TabState::Disconnected {
                reason: reason
                    .as_ref()
                    .map(|failure| failure.detail().to_owned())
                    .unwrap_or_default(),
            },
            None => TabState::Disconnected {
                reason: String::new(),
            },
        }
    }

    /// The forward control of the connected SSH tab `tab`; any other tab is `InvalidRequest`.
    fn forward_control(&mut self, tab: api::TabId) -> Result<ForwardControl, ApiError> {
        let id = self.terminal(tab)?;
        self.sessions
            .forward_control(id)
            .filter(|_| self.sessions.is_connected(id))
            .ok_or_else(|| ApiError::invalid(format!("tab {} is not a connected SSH tab", tab.0)))
    }

    fn disconnect(&mut self, tab: api::TabId) -> Result<(), ApiError> {
        let (id, kind) = self.find(tab)?;
        match kind {
            TabKind::Terminal => self.sessions.disconnect(id),
            TabKind::RemoteDisplay if self.rdp.state(id).is_some() => self.rdp.disconnect(id),
            TabKind::RemoteDisplay => {
                if let Some((_, vnc)) = self.windows.display_tab_mut::<VncTab>(id) {
                    vnc.disconnect();
                }
            }
            TabKind::Files => {
                if let Some(files) = self.windows.files_tab_mut(id) {
                    files.disconnect();
                }
            }
        }
        Ok(())
    }

    /// The tab with the API's id `tab` as the windows know it, if it is open.
    pub fn open_tab(&self, tab: api::TabId) -> Option<TabId> {
        self.find(tab).ok().map(|(id, _)| id)
    }

    /// A tab that takes sent text, with what it takes: a terminal tab, or a VNC tab (the RDP
    /// and file-manager kinds and missing tabs keep their errors).
    pub fn send_target(&self, tab: api::TabId) -> Result<(TabId, SendKind), ApiError> {
        let (id, kind) = self.find(tab)?;
        let vnc = kind == TabKind::RemoteDisplay
            && SendTabs::new(self.windows, self.sessions).kind(id) == Some(SendKind::Vnc);
        if vnc {
            Ok((id, SendKind::Vnc))
        } else {
            self.terminal(tab).map(|id| (id, SendKind::Terminal))
        }
    }

    /// Writes `bytes` to `tab` as `kind` takes them: a terminal tab gets them as they are, a VNC
    /// tab gets them typed (see [`ByteKeys`]). Characters with no key on a VNC desktop are left
    /// out, as they are for the send panel, and counted.
    fn deliver(
        tabs: &SendTabs<'_>,
        tab: TabId,
        kind: SendKind,
        bytes: &[u8],
    ) -> Result<SendResult, ApiError> {
        match kind {
            SendKind::Terminal if tabs.send(tab, bytes) => Ok(SendResult::default()),
            SendKind::Terminal => Err(ApiError::new(
                ErrorKind::Unavailable,
                "the tab is not connected or its input is full",
            )),
            SendKind::Vnc | SendKind::Rdp => {
                let pieces = ByteKeys::new(bytes).pieces().map_err(|_| {
                    ApiError::invalid("a VNC tab takes text and keys, not bytes that are not UTF-8")
                })?;
                tabs.type_pieces(tab, &pieces)
                    .map(|skipped| SendResult {
                        skipped: u32::try_from(skipped).unwrap_or(u32::MAX),
                    })
                    .map_err(|refusal| {
                        ApiError::new(
                            ErrorKind::Unavailable,
                            strings::desktop_send_refused(kind == SendKind::Rdp, refusal),
                        )
                    })
            }
        }
    }

    fn send(&mut self, tab: api::TabId, bytes: &[u8]) -> Result<SendResult, ApiError> {
        let (id, kind) = self.send_target(tab)?;
        Self::deliver(&SendTabs::new(self.windows, self.sessions), id, kind, bytes)
    }

    fn screen(&self, tab: api::TabId) -> Result<ScreenText, ApiError> {
        let terminal = self.terminal_of(tab)?;
        let grid = terminal.parser().grid();
        let cursor = grid.cursor();
        Ok(ScreenText {
            lines: grid.visible_rows().map(|row| row.text()).collect(),
            cursor_row: u32::try_from(cursor.row).unwrap_or(u32::MAX),
            cursor_column: u32::try_from(cursor.col).unwrap_or(u32::MAX),
        })
    }

    fn scrollback(&self, tab: api::TabId, lines: usize) -> Result<Vec<String>, ApiError> {
        let terminal = self.terminal_of(tab)?;
        let mut newest: Vec<String> = terminal
            .parser()
            .scrollback()
            .iter()
            .rev()
            .take(lines)
            .map(|row| row.text())
            .collect();
        newest.reverse();
        Ok(newest)
    }

    fn read_text(&self, tab: api::TabId, spec: &ReadTextSpec) -> Result<TextPage, ApiError> {
        let parser = self.terminal_of(tab)?.parser();
        Ok(spec.page(&TerminalRows {
            scrollback: parser.scrollback(),
            grid: parser.grid(),
        }))
    }

    fn text(&self, tab: api::TabId) -> Result<String, ApiError> {
        let mut lines = self.scrollback(tab, WAIT_SCROLLBACK)?;
        lines.extend(self.screen(tab)?.lines);
        Ok(lines.join("\n"))
    }

    pub(super) fn terminal_of(
        &self,
        tab: api::TabId,
    ) -> Result<&crate::widgets::terminal::Terminal, ApiError> {
        let id = self.terminal(tab)?;
        self.windows
            .workspaces()
            .flat_map(|(_, workspace)| workspace.tabs())
            .find(|open| open.id() == id)
            .and_then(|open| open.content().terminal())
            .ok_or_else(|| ApiError::not_found(format!("no tab {}", tab.0)))
    }

    /// Resolves `target` as the send panel does and writes to each tab (VNC tabs are typed
    /// into); returns the tabs written to. A tab the write is refused on is left out. Nothing is
    /// written when the target reaches a local shell the caller may not reach.
    fn broadcast(
        &self,
        target: &SendTarget<api::TabId>,
        bytes: &[u8],
        caller: &BroadcastCaller,
    ) -> Result<Vec<api::TabId>, ApiError> {
        let open = OpenTabs::collect(self.windows, self.sessions);
        let by_number: HashMap<u64, TabId> =
            open.rows.iter().map(|row| (row.id.get(), row.id)).collect();
        let target = match target {
            SendTarget::CurrentTab => SendTarget::CurrentTab,
            SendTarget::AllTabsInWindow => SendTarget::AllTabsInWindow,
            SendTarget::AllTilesInView => SendTarget::AllTilesInView,
            SendTarget::Selected(tabs) => SendTarget::Selected(
                tabs.iter()
                    .filter_map(|tab| by_number.get(&tab.0).copied())
                    .collect(),
            ),
            SendTarget::Group(group) => SendTarget::Group(*group),
        };
        let groups = self.groups();
        let resolved = target.resolve(&open.context, &groups, &HashSet::new());
        let local: Vec<api::TabId> = resolved
            .iter()
            .filter(|tab| self.is_local_shell(**tab))
            .map(|tab| api::TabId(tab.get()))
            .collect();
        caller.local_shells.admit_tabs("broadcast.send", &local)?;
        let tabs = SendTabs::new(self.windows, self.sessions);
        // A tab another run holds takes nothing from this caller.
        let held_by_other = |tab: TabId| {
            self.holds
                .holder(api::TabId(tab.get()))
                .is_some_and(|hold| caller.run.as_ref() != Some(&hold.key))
        };
        Ok(resolved
            .into_iter()
            .filter(|tab| {
                !held_by_other(*tab)
                    && tabs
                        .kind(*tab)
                        .is_some_and(|kind| Self::deliver(&tabs, *tab, kind, bytes).is_ok())
            })
            .map(|tab| api::TabId(tab.get()))
            .collect())
    }

    /// Whether `tab` is a terminal tab running a local shell.
    fn is_local_shell(&self, tab: TabId) -> bool {
        self.sessions
            .spec(tab)
            .is_some_and(|spec| spec.protocol() == Protocol::LocalShell)
    }

    fn groups(&self) -> Vec<BroadcastGroup> {
        let Some(store) = self
            .data_dir
            .and_then(|dir| TypedStore::<BroadcastGroup>::open(dir, STORE_BACKUPS).ok())
        else {
            return Vec::new();
        };
        store
            .list()
            .unwrap_or_default()
            .into_iter()
            .filter_map(|id| store.load(id).ok())
            .map(|loaded| loaded.into_value())
            .collect()
    }
}

/// A terminal's history and screen as the rows `tabs.read_text` pages over.
struct TerminalRows<'a> {
    scrollback: &'a Scrollback,
    grid: &'a Grid,
}

impl TerminalRows<'_> {
    fn row(&self, position: usize) -> Option<&Row> {
        match position.checked_sub(self.scrollback.len()) {
            None => self.scrollback.get(position),
            Some(screen) => self.grid.row(screen),
        }
    }
}

impl TextRows for TerminalRows<'_> {
    fn oldest(&self) -> u64 {
        self.scrollback.first_abs()
    }

    fn history(&self) -> usize {
        self.scrollback.len()
    }

    fn screen(&self) -> usize {
        self.grid.rows()
    }

    fn wrapped(&self, position: usize) -> bool {
        self.row(position).is_some_and(|row| row.is_wrapped())
    }

    fn text(&self, position: usize) -> String {
        self.row(position).map(|row| row.text()).unwrap_or_default()
    }
}

/// [`Host`] for the GUI. Build it once (`Automation::open`) and share it as `Arc<dyn Host>`.
pub struct GuiHost {
    calls: mpsc::UnboundedSender<Event>,
    vault: VaultSlot,
    /// Where an attended run asks the user to unlock the vault for a script secret; without it
    /// a locked vault answers at once.
    unlock: Option<UnlockHub>,
    next_prompt: AtomicU64,
    /// Numbers the shell-mode captures of `tabs.run_command`.
    next_capture: AtomicU64,
    /// The tabs the app's own runs hold, which broadcasts leave out and writes respect.
    holds: TabHolds,
    /// Where the updates of runs wait for the UI thread.
    board: RunBoard,
    /// Writes the files of `export.write`; without it the call is unavailable.
    export: Option<ScriptExport>,
    /// Reads and imports the files of `import.apply`; without it the call is unavailable.
    import: Option<ScriptImport>,
}

/// Tells the UI thread a question stopped waiting when the future that asked it is dropped.
struct Withdraw<'a> {
    calls: &'a mpsc::UnboundedSender<Event>,
    id: PromptId,
}

impl Drop for Withdraw<'_> {
    fn drop(&mut self) {
        let _ = self.calls.send(Event::Host(HostCall::UiWithdrawn(self.id)));
    }
}

impl GuiHost {
    pub fn new(calls: mpsc::UnboundedSender<Event>, vault: VaultSlot) -> Self {
        Self {
            calls,
            vault,
            unlock: None,
            next_prompt: AtomicU64::new(1),
            next_capture: AtomicU64::new(1),
            holds: TabHolds::default(),
            board: RunBoard::default(),
            export: None,
            import: None,
        }
    }

    /// Lets attended runs ask through `hub` to unlock the vault when a script secret needs it.
    #[must_use]
    pub fn with_unlock(mut self, hub: Option<UnlockHub>) -> Self {
        self.unlock = hub;
        self
    }

    /// Lets scripts write exports of the saved configuration through `export`.
    #[must_use]
    pub fn with_export(mut self, export: ScriptExport) -> Self {
        self.export = Some(export);
        self
    }

    /// Lets scripts preview export files, and import them once the user confirms, through
    /// `import`.
    #[must_use]
    pub fn with_import(mut self, import: ScriptImport) -> Self {
        self.import = Some(import);
        self
    }

    /// Runs `work` on a blocking thread: an import derives a key and reads and writes files.
    async fn off_thread<T: Send + 'static>(
        work: impl FnOnce() -> Result<T, ApiError> + Send + 'static,
    ) -> Result<T, ApiError> {
        tokio::task::spawn_blocking(work)
            .await
            .map_err(|_| ApiError::new(ErrorKind::Unavailable, "the import was interrupted"))?
    }

    /// Shares `holds` with the app, which fills them.
    #[must_use]
    pub fn with_holds(mut self, holds: TabHolds) -> Self {
        self.holds = holds;
        self
    }

    /// The vault the script secrets are read from.
    pub fn vault_slot(&self) -> &VaultSlot {
        &self.vault
    }

    /// Where the unlock dialog is asked for, when anyone can answer.
    pub fn unlock_hub(&self) -> Option<&UnlockHub> {
        self.unlock.as_ref()
    }

    /// The board the runs' progress and results are posted to.
    pub fn board(&self) -> &RunBoard {
        &self.board
    }

    /// A number for a dialog that no host call asks for, unique among the ones calls ask for.
    pub fn next_prompt_id(&self) -> PromptId {
        self.next_prompt.fetch_add(1, Ordering::Relaxed)
    }

    /// Sends a call to the UI thread when polled and waits for its answer.
    fn ask<T: Send + 'static>(
        &self,
        call: impl FnOnce(Answer<T>) -> HostCall + Send + 'static,
    ) -> HostFuture<'_, T> {
        let calls = self.calls.clone();
        Box::pin(async move { ask_ui(&calls, call).await })
    }

    /// Why the app has no vault to read, for a script's error or the log.
    pub(crate) fn no_vault_reason(&self) -> &'static str {
        if self.vault.is_unopened() {
            "the vault could not be opened"
        } else {
            "there is no vault"
        }
    }

    /// Runs `read` on the vault the app has now; an error without one.
    fn with_vault<T>(
        &self,
        read: impl FnOnce(&Vault) -> Result<T, ApiError>,
    ) -> Result<T, ApiError> {
        let vault = self
            .vault
            .get()
            .ok_or_else(|| ApiError::new(ErrorKind::Unavailable, self.no_vault_reason()))?;
        read(&vault.lock_recover())
    }

    /// The app's vault once it is unlocked. While it is locked an attended run asks the user to
    /// unlock it and waits (the hub's Skip cool-down applies, and dropping the future stops the
    /// wait); an unattended one, or a Skip, gets [`VaultError::Locked`] at once.
    async fn unlocked_vault(&self, origin: &CallOrigin) -> Result<Arc<Mutex<Vault>>, VaultError> {
        let vault = self.vault.get().ok_or(VaultError::NotInitialized)?;
        if vault.lock_recover().is_unlocked() {
            return Ok(vault);
        }
        match &self.unlock {
            Some(hub) if origin.attended() && hub.ask().await => Ok(vault),
            _ => Err(VaultError::Locked),
        }
    }

    /// The script secret `call` on the unlocked vault, logged without the value: a use as info,
    /// a refusal of the allowed list as a warning.
    async fn script_secret_call<T>(
        &self,
        origin: &CallOrigin,
        call: &ScriptSecretCall<'_>,
        use_vault: impl FnOnce(&mut Vault) -> Result<T, VaultError>,
    ) -> Result<T, ApiError> {
        let result = match self.unlocked_vault(origin).await {
            Ok(vault) => use_vault(&mut vault.lock_recover()),
            Err(err) => Err(err),
        };
        log_script_secret(origin, call, call.outcome(&result));
        result.map_err(|err| match err {
            VaultError::NotInitialized => {
                ApiError::new(ErrorKind::Unavailable, self.no_vault_reason())
            }
            err => ScriptSecretCall::api_error(&err),
        })
    }

    /// The password of vault entry `id` for the caller `origin`: a link is read from its
    /// external source off the UI thread. An attended caller whose source is locked is asked to
    /// unlock it; an unattended one fails with the locked message. An entry that lists the
    /// scripts allowed to read it is refused to every caller whose script is not listed,
    /// before anything is read ([`Self::check_allowed_scripts`]).
    pub async fn password_as(
        &self,
        origin: &CallOrigin,
        id: CredentialRef,
    ) -> Result<Secret<String>, ApiError> {
        self.check_allowed_scripts(origin, id)?;
        let reader = if origin.attended() {
            Reader::Attended
        } else {
            Reader::Unattended
        };
        self.password_for(reader, id).await
    }

    /// Fails unless the script of `origin` may read entry `id` ([`EntryScripts::check`]); without
    /// a vault the read itself reports it.
    fn check_allowed_scripts(
        &self,
        origin: &CallOrigin,
        id: CredentialRef,
    ) -> Result<(), ApiError> {
        let Some(vault) = self.vault.get() else {
            return Ok(());
        };
        let allowed = vault.lock_recover().allowed_scripts(id);
        let checked = EntryScripts::check(origin.script(), allowed);
        if checked
            .as_ref()
            .is_err_and(|err| err.kind == ErrorKind::PermissionDenied)
        {
            tracing::warn!(
                script = origin.label(),
                "a script was refused a vault entry that does not allow it"
            );
        }
        checked
    }

    /// Fails unless the script of `origin` may use every entry of `ids`; asks an attended run to
    /// unlock the vault ([`Self::unlocked_vault`]), also when `ids` is empty.
    async fn check_entries(
        &self,
        origin: &CallOrigin,
        ids: &[CredentialRef],
    ) -> Result<(), ApiError> {
        self.unlocked_vault(origin).await.map_err(|err| {
            let message = match err {
                VaultError::NotInitialized => self.no_vault_reason(),
                _ => "the vault is locked or cannot be read",
            };
            ApiError::new(ErrorKind::Unavailable, message)
        })?;
        ids.iter()
            .try_for_each(|id| self.check_allowed_scripts(origin, *id))
    }

    async fn password_for(
        &self,
        reader: Reader,
        id: CredentialRef,
    ) -> Result<Secret<String>, ApiError> {
        let vault = self
            .vault
            .get()
            .ok_or_else(|| ApiError::new(ErrorKind::Unavailable, self.no_vault_reason()))?;
        let read = self.vault.sources().read_asking(vault, id, reader).await;
        match read {
            Ok(loaded) => match &loaded.into_value().kind {
                EntryKind::Password(password) => Ok(Secret::new(password.expose_secret().clone())),
                EntryKind::SshKey { .. } | EntryKind::KeyFileRef(_) => {
                    Err(ApiError::invalid("the vault entry is not a password"))
                }
            },
            Err(VaultError::EntryNotFound(_)) => {
                Err(ApiError::not_found("the vault entry does not exist"))
            }
            Err(err @ VaultError::Source { .. }) => {
                let locked = matches!(
                    &err,
                    VaultError::Source {
                        error: SourceError::Locked,
                        ..
                    }
                );
                let message = if locked && reader == Reader::Unattended {
                    format!(
                        "{err}; an unattended run unlocks a credential source only with the \
                         vault entry its configuration names, and not where your administrator \
                         forbids it"
                    )
                } else {
                    err.to_string()
                };
                Err(ApiError::new(ErrorKind::Unavailable, message))
            }
            Err(_) => Err(ApiError::new(
                ErrorKind::Unavailable,
                "the vault is locked or cannot be read",
            )),
        }
    }

    /// The vault fields `requests` name, for a run of `origin` about to start. A locked vault
    /// asks an attended run's user to unlock it, once; an unattended run, a Skip or a vault
    /// that cannot be listed is the error. Without a vault every entry is missing. A link is
    /// read through its source only for a field it does not hold locally, and an attended
    /// reader is asked to unlock a locked source, as a credential read is. No secret is kept.
    pub async fn vault_fields(
        &self,
        origin: &CallOrigin,
        requests: Vec<VaultRequest>,
    ) -> Result<VaultValues, VaultError> {
        let vault = match self.unlocked_vault(origin).await {
            Ok(vault) => vault,
            Err(VaultError::NotInitialized) => {
                return Ok(VaultValues::missing(&requests, self.no_vault_reason()));
            }
            Err(err) => return Err(err),
        };
        let summaries = vault.lock_recover().list_summaries()?;
        let (mut values, links) = VaultFieldRead::new(requests).listed(&summaries);
        let reader = if origin.attended() {
            Reader::Attended
        } else {
            Reader::Unattended
        };
        for id in links {
            let read = self
                .vault
                .sources()
                .read_asking(vault.clone(), id, reader)
                .await
                .map(Loaded::into_value)
                .map_err(|err| err.to_string());
            VaultFieldRead::fetched(&mut values, id, read.as_ref().map_err(String::clone));
        }
        Ok(values)
    }

    /// Adds `script`, the identity the host derived from a script file, to the allowed list of
    /// the script secret `name`, as the user confirmed in a window; returns whether it was added
    /// (`false`: listed already). The value stays as it is. A locked vault asks for the unlock
    /// dialog and a Skip changes nothing; refused under the admin policy `forbidden`. Logged
    /// with the script and the name, never the value.
    pub async fn grant_script_secret(
        &self,
        name: &ScriptSecretName,
        script: &ScriptIdentity,
        forbidden: bool,
    ) -> Result<bool, GrantError> {
        let result = if forbidden {
            Err(GrantError::Forbidden)
        } else {
            let user = CallOrigin::new(script.as_str(), true);
            match self.unlocked_vault(&user).await {
                Ok(vault) => AllowedScriptGrant { script, name }
                    .apply(&mut vault.lock_recover())
                    .map_err(GrantError::from),
                Err(VaultError::NotInitialized) if self.vault.is_unopened() => {
                    Err(GrantError::Vault(self.no_vault_reason().to_owned()))
                }
                Err(err) => Err(GrantError::from(err)),
            }
        };
        match &result {
            Ok(added) => tracing::info!(
                script = %script,
                secret = %name,
                added,
                "script secret allowed list widened"
            ),
            Err(err) => tracing::warn!(
                script = %script,
                secret = %name,
                reason = %err,
                "script secret allowed list not widened"
            ),
        }
        result
    }
}

/// Why a script could not be added to a script secret's allowed list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GrantError {
    Forbidden,
    Locked,
    NoVault,
    Missing,
    /// The list holds [`MAX_ALLOWED_SCRIPTS`] scripts already.
    ListFull,
    Vault(String),
}

impl fmt::Display for GrantError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Forbidden => {
                f.write_str("your administrator does not allow scripts to use script secrets")
            }
            Self::Locked => f.write_str("the vault is locked"),
            Self::NoVault => f.write_str("there is no vault"),
            Self::Missing => f.write_str("the script secret does not exist"),
            Self::ListFull => write!(
                f,
                "the script secret already allows {MAX_ALLOWED_SCRIPTS} scripts, the most it can"
            ),
            Self::Vault(reason) => write!(f, "the allowed scripts cannot be changed: {reason}"),
        }
    }
}

impl std::error::Error for GrantError {}

impl From<VaultError> for GrantError {
    fn from(err: VaultError) -> Self {
        match err {
            VaultError::Locked => Self::Locked,
            VaultError::NotInitialized => Self::NoVault,
            VaultError::ScriptSecretNotFound => Self::Missing,
            VaultError::TooManyAllowedScripts => Self::ListFull,
            other => Self::Vault(other.to_string()),
        }
    }
}

/// The log line of a script secret call that ended as `outcome`; nothing for `None`. Names the
/// run, the script and the secret, never the value.
fn log_script_secret(
    origin: &CallOrigin,
    call: &ScriptSecretCall<'_>,
    outcome: Option<ScriptSecretOutcome>,
) {
    match outcome {
        Some(ScriptSecretOutcome::Used) => tracing::info!(
            run = origin.label(),
            script = %call.script,
            secret = %call.name,
            access = call.access.verb(),
            "script secret used"
        ),
        Some(ScriptSecretOutcome::Denied(condition)) => tracing::warn!(
            run = origin.label(),
            script = %call.script,
            secret = %call.name,
            access = call.access.verb(),
            condition = condition.as_str(),
            "script secret refused"
        ),
        None => {}
    }
}

/// The log line of a script's tag write on vault entry `id`: a change as info, a failure as a
/// warning. Names the run, the entry and how many tags it has now, never the tags, which the
/// vault keeps sealed like labels.
fn log_vault_tags(
    origin: &CallOrigin,
    id: CredentialRef,
    tags: &[String],
    result: &Result<(), VaultError>,
) {
    match result {
        Ok(()) => tracing::info!(
            run = origin.label(),
            credential = %id.0,
            tags = tags.len(),
            "vault entry tags changed by a script"
        ),
        Err(err) => tracing::warn!(
            run = origin.label(),
            credential = %id.0,
            reason = %err,
            "vault entry tags not changed"
        ),
    }
}

impl From<InvokeError> for ApiError {
    fn from(error: InvokeError) -> Self {
        match error {
            InvokeError::NoSuchBar => ApiError::not_found("no such button bar"),
            InvokeError::NoSuchButton => ApiError::not_found("the bar has no such button"),
            InvokeError::NoSuchTab => ApiError::not_found("the tab is not a session"),
            InvokeError::Refused(reason) => {
                let message = strings::button_bars_refusal(reason);
                match reason {
                    Reason::NotConnected => ApiError::new(ErrorKind::Unavailable, message),
                    Reason::LocalShell => ApiError::denied(message),
                    _ => ApiError::invalid(message),
                }
            }
            InvokeError::MissingAnswers(labels) => ApiError::invalid(format!(
                "the button asks for values the call did not answer: {}; pass them in `answers` \
                 or set `use_defaults`",
                labels
                    .iter()
                    .map(|label| format!("`{label}`"))
                    .collect::<Vec<_>>()
                    .join(", ")
            )),
            InvokeError::UnknownAnswer(label) => {
                ApiError::invalid(format!("the button has no prompt `{label}`"))
            }
            InvokeError::EntryScripts(err) => err,
            InvokeError::VaultDenied => ApiError::denied(
                "the button types a vault entry that the caller's `vault` grant does not list",
            ),
            InvokeError::Failed(reason) => ApiError::new(ErrorKind::Unavailable, reason),
        }
    }
}

fn gui_gone() -> ApiError {
    ApiError::new(ErrorKind::Unavailable, "the GUI is not answering")
}

/// Sends a call to the UI thread over `calls` and waits for its answer.
pub(super) async fn ask_ui<T>(
    calls: &mpsc::UnboundedSender<Event>,
    call: impl FnOnce(Answer<T>) -> HostCall + Send,
) -> Result<T, ApiError> {
    let (tx, rx) = oneshot::channel();
    if calls.send(Event::Host(call(Reply::new(tx)))).is_err() {
        return Err(gui_gone());
    }
    rx.await.unwrap_or_else(|_| Err(gui_gone()))
}

impl Host for GuiHost {
    fn tab_holder(&self, tab: api::TabId) -> Option<TabHolder> {
        self.holds.holder(tab).map(|hold| TabHolder {
            run: hold.key,
            label: hold.script,
        })
    }

    fn tab_acquire(&self, run: &RunKey, tab: api::TabId) -> HostFuture<'_, ()> {
        let run = run.clone();
        self.ask(move |reply| HostCall::Hold(run, vec![tab], reply))
    }

    fn run_update(&self, run: RunKey, update: RunUpdate) -> HostFuture<'_, ()> {
        if self.board.post(&run, update) {
            let _ = self.calls.send(Event::RunUpdates);
        }
        Box::pin(async { Ok(()) })
    }

    fn profile_validators(&self) -> ProfileValidators {
        ProfileValidators::default()
            .with_highlight(HighlightValidator)
            .with_ssh_config(AlgorithmValidator)
    }

    fn tabs(&self) -> HostFuture<'_, Vec<TabInfo>> {
        self.ask(HostCall::Tabs)
    }

    fn connect(&self, session: SessionId) -> HostFuture<'_, TabInfo> {
        self.ask(move |reply| HostCall::Connect(session, reply))
    }

    fn forwards(&self, tab: api::TabId) -> HostFuture<'_, Vec<api::ForwardInfo>> {
        let control = self.ask(move |reply| HostCall::ForwardControl(tab, reply));
        Box::pin(async move {
            let running = control.await?.snapshot();
            Ok(running.iter().map(forward_info).collect())
        })
    }

    fn add_forward(
        &self,
        tab: api::TabId,
        spec: PortForwardSpec,
    ) -> HostFuture<'_, api::ForwardInfo> {
        let control = self.ask(move |reply| HostCall::ForwardControl(tab, reply));
        Box::pin(async move {
            let answer = control.await?.add(spec).map_err(forward_refusal)?;
            let started = answer.await.map_err(|_| gui_gone())?;
            started
                .map(|info| forward_info(&info))
                .map_err(forward_refusal)
        })
    }

    fn remove_forward(&self, tab: api::TabId, id: u64) -> HostFuture<'_, ()> {
        let control = self.ask(move |reply| HostCall::ForwardControl(tab, reply));
        Box::pin(async move {
            let answer = control
                .await?
                .remove(ForwardKey::from_number(id))
                .map_err(forward_refusal)?;
            answer
                .await
                .map_err(|_| gui_gone())?
                .map_err(forward_refusal)
        })
    }

    fn disconnect(&self, tab: api::TabId) -> HostFuture<'_, ()> {
        self.ask(move |reply| HostCall::Disconnect(tab, reply))
    }

    fn send(&self, tab: api::TabId, bytes: Vec<u8>) -> HostFuture<'_, SendResult> {
        self.ask(move |reply| HostCall::Send(tab, Bytes(bytes), reply))
    }

    fn read_screen(&self, tab: api::TabId) -> HostFuture<'_, ScreenText> {
        self.ask(move |reply| HostCall::Screen(tab, reply))
    }

    fn read_scrollback(&self, tab: api::TabId, lines: u32) -> HostFuture<'_, Vec<String>> {
        self.ask(move |reply| HostCall::Scrollback(tab, lines, reply))
    }

    fn read_text(&self, tab: api::TabId, spec: ReadTextSpec) -> HostFuture<'_, TextPage> {
        self.ask(move |reply| HostCall::ReadText(tab, spec, reply))
    }

    fn wait_for(&self, tab: api::TabId, pattern: WaitPattern) -> HostFuture<'_, WaitMatch> {
        Box::pin(async move {
            loop {
                let text = self.ask(move |reply| HostCall::Text(tab, reply)).await?;
                if let Some(found) = pattern.find(&text) {
                    return Ok(WaitMatch {
                        text: found.to_owned(),
                    });
                }
                tokio::time::sleep(WAIT_POLL).await;
            }
        })
    }

    fn broadcast(
        &self,
        target: SendTarget<api::TabId>,
        bytes: Vec<u8>,
        caller: BroadcastCaller,
    ) -> HostFuture<'_, Vec<api::TabId>> {
        let run = caller.run.clone();
        let reached =
            self.ask(move |reply| HostCall::Broadcast(target, Bytes(bytes), caller, reply));
        Box::pin(async move {
            let tabs = reached.await?;
            if let Some(run) = run {
                // The tabs it typed into are the tabs it holds; a refused hold changes nothing.
                let held = tabs.clone();
                let _ = self
                    .ask(move |reply| HostCall::Hold(run, held, reply))
                    .await;
            }
            Ok(tabs)
        })
    }

    fn invoke_button(&self, tab: api::TabId, bar: ButtonBarId, index: u32) -> HostFuture<'_, ()> {
        self.invoke_button_with(
            tab,
            bar,
            index,
            ButtonAnswers::default(),
            VaultAccess::none(),
        )
    }

    fn invoke_button_with(
        &self,
        tab: api::TabId,
        bar: ButtonBarId,
        index: u32,
        answers: ButtonAnswers,
        vault: VaultAccess,
    ) -> HostFuture<'_, ()> {
        self.ask(move |reply| HostCall::InvokeButton(tab, bar, index, answers, vault, reply))
    }

    fn ui(&self, origin: CallOrigin, prompt: UiPrompt) -> HostFuture<'_, UiAnswer> {
        let id = self.next_prompt_id();
        Box::pin(async move {
            let (tx, rx) = oneshot::channel();
            let call = HostCall::Ui(Box::new(UiCall {
                id,
                origin,
                prompt,
                reply: Reply::new(tx),
            }));
            if self.calls.send(Event::Host(call)).is_err() {
                return Err(gui_gone());
            }
            // Dropping this future while it waits (cancel, timeout) takes the dialog away.
            let _withdraw = Withdraw {
                calls: &self.calls,
                id,
            };
            rx.await.unwrap_or_else(|_| Err(gui_gone()))
        })
    }

    fn run_command(
        &self,
        origin: CallOrigin,
        spec: RunCommandSpec,
    ) -> HostFuture<'_, CommandOutput> {
        let capture = self.next_capture.fetch_add(1, Ordering::Relaxed);
        Box::pin(CommandRun::new(self.calls.clone(), capture, origin, spec).run())
    }

    fn vault_entries(&self) -> HostFuture<'_, Vec<CredentialRef>> {
        let entries = self.with_vault(|vault| {
            vault
                .list_entries()
                .map_err(|err| ApiError::new(ErrorKind::Unavailable, err.to_string()))
        });
        Box::pin(async move { entries })
    }

    fn vault_usernames(
        &self,
        ids: Vec<CredentialRef>,
    ) -> HostFuture<'_, HashMap<CredentialRef, String>> {
        let summaries = self
            .with_vault(|vault| Ok(vault.list_summaries().ok()))
            .ok()
            .flatten()
            .unwrap_or_default();
        let names = summaries
            .into_iter()
            .filter(|summary| ids.contains(&summary.id))
            .filter_map(|summary| Some((summary.id, summary.username?)))
            .collect();
        Box::pin(async move { Ok(names) })
    }

    fn vault_tag_credentials(&self) -> HostFuture<'_, TagCredentials> {
        let tagged = self.vault.tag_credentials();
        Box::pin(async move { Ok(tagged) })
    }

    fn vault_find(&self, labels: Vec<String>) -> HostFuture<'_, Vec<VaultMatch>> {
        let matches = self
            .with_vault(|vault| {
                vault
                    .find_labels(&labels)
                    .map_err(|err| ApiError::new(ErrorKind::Unavailable, err.to_string()))
            })
            .map(transitus_cli::vault_matches)
            .unwrap_or_else(|_| labels.into_iter().map(VaultMatch::unavailable).collect());
        Box::pin(async move { Ok(matches) })
    }

    fn check_vault_entries(
        &self,
        origin: CallOrigin,
        ids: Vec<CredentialRef>,
    ) -> HostFuture<'_, ()> {
        Box::pin(async move { self.check_entries(&origin, &ids).await })
    }

    fn set_vault_tags(
        &self,
        origin: CallOrigin,
        id: CredentialRef,
        tags: Vec<String>,
    ) -> HostFuture<'_, ()> {
        Box::pin(async move {
            let write = VaultTagWrite { id, tags: &tags };
            let result = match self.unlocked_vault(&origin).await {
                Ok(vault) => write.apply(&mut vault.lock_recover()),
                Err(err) => Err(err),
            };
            log_vault_tags(&origin, id, &tags, &result);
            result.map_err(|err| match err {
                VaultError::NotInitialized => {
                    ApiError::new(ErrorKind::Unavailable, self.no_vault_reason())
                }
                err => VaultTagWrite::api_error(&err),
            })
        })
    }

    fn export_write(&self, _origin: CallOrigin, job: ExportJob) -> HostFuture<'_, ExportWritten> {
        let Some(export) = self.export.clone() else {
            return Box::pin(async {
                Err(ApiError::new(
                    ErrorKind::Unavailable,
                    "the saved configuration is not open",
                ))
            });
        };
        Box::pin(async move {
            tokio::task::spawn_blocking(move || export.write(&job))
                .await
                .map_err(|_| ApiError::new(ErrorKind::Unavailable, "the export was interrupted"))?
        })
    }

    /// A preview runs at once. An apply always asks the user first, whatever scopes the run
    /// holds, and writes only on Import; nobody can answer for an unattended run, so it is
    /// refused.
    fn import_apply(&self, origin: CallOrigin, job: ImportJob) -> HostFuture<'_, ImportReport> {
        let Some(import) = self.import.clone() else {
            return Box::pin(async {
                Err(ApiError::new(
                    ErrorKind::Unavailable,
                    "the saved configuration is not open",
                ))
            });
        };
        Box::pin(async move {
            if !job.applies() {
                let saved = SavedLogins::of(self).await;
                return Self::off_thread(move || {
                    import.stage(&job, &saved).map(StagedImport::into_report)
                })
                .await;
            }
            if !origin.attended() {
                return Err(ApiError::denied(
                    "applying an import needs the user to confirm it in Transitus, and nobody \
                     attends this run; preview it instead",
                ));
            }
            let saved = SavedLogins::of(self).await;
            let staged = {
                let (import, job) = (import.clone(), job.clone());
                Self::off_thread(move || import.stage(&job, &saved)).await?
            };
            let risks = staged.risks();
            let lines: Vec<String> = risks.brief_lines().collect();
            let question =
                UiPrompt::Confirm(staged.report().confirmation(&job, &lines, risks.more));
            if self.ui(origin, question).await? != UiAnswer::Confirm(true) {
                return Err(ApiError::new(
                    ErrorKind::Cancelled,
                    "the import was not confirmed; nothing was changed",
                ));
            }
            let imported = Self::off_thread(move || import.apply(staged)).await?;
            if imported.settings_changed || imported.profiles_written {
                let _ = self.calls.send(Event::ImportApplied {
                    settings: imported.settings_changed,
                    profiles: imported.profiles_written,
                });
            }
            Ok(imported.report)
        })
    }

    fn resolve_password(
        &self,
        origin: CallOrigin,
        id: CredentialRef,
    ) -> HostFuture<'_, Secret<String>> {
        Box::pin(async move { self.password_as(&origin, id).await })
    }

    fn script_secret(
        &self,
        origin: CallOrigin,
        script: ScriptIdentity,
        name: ScriptSecretName,
    ) -> HostFuture<'_, Secret<String>> {
        Box::pin(async move {
            let call = ScriptSecretCall::read(&script, &name);
            self.script_secret_call(&origin, &call, |vault| call.get(vault))
                .await
        })
    }

    fn set_script_secret(
        &self,
        origin: CallOrigin,
        script: ScriptIdentity,
        name: ScriptSecretName,
        value: Secret<String>,
    ) -> HostFuture<'_, bool> {
        Box::pin(async move {
            let call = ScriptSecretCall::write(&script, &name);
            self.script_secret_call(&origin, &call, |vault| call.set(vault, value))
                .await
        })
    }

    fn script_secret_unlisted(
        &self,
        origin: &CallOrigin,
        script: &ScriptIdentity,
        name: &ScriptSecretName,
        access: ScriptSecretAccess,
    ) {
        let call = ScriptSecretCall {
            script,
            name,
            access,
        };
        let denied = ScriptSecretOutcome::Denied(ScriptSecretDenial::NotListed);
        log_script_secret(origin, &call, Some(denied));
    }
}

/// A running forward as the API describes it.
pub(super) fn forward_info(info: &ActiveForwardInfo) -> api::ForwardInfo {
    use transitus_ssh::forward::ForwardKind;
    let (kind, listen, port, destination) = match &info.kind {
        ForwardKind::Local {
            bind_addr,
            bind_port,
            remote_host,
            remote_port,
        } => (
            api::ForwardType::Local,
            bind_addr.to_string(),
            *bind_port,
            Some(format!("{remote_host}:{remote_port}")),
        ),
        ForwardKind::Remote {
            remote_bind_addr,
            remote_bind_port,
            local_host,
            local_port,
        } => (
            api::ForwardType::Remote,
            remote_bind_addr.clone(),
            *remote_bind_port,
            Some(format!("{local_host}:{local_port}")),
        ),
        ForwardKind::Dynamic {
            bind_addr,
            bind_port,
        } => (
            api::ForwardType::Dynamic,
            bind_addr.to_string(),
            *bind_port,
            None,
        ),
    };
    api::ForwardInfo {
        id: info.key.get(),
        kind,
        listen,
        port,
        destination,
    }
}

/// The API error for a forward the session refused. The session reports why in words; one that
/// names the administrator policy is a permission error, one that could not reach a connected
/// session is `Unavailable`, the rest are the caller's to fix.
pub(super) fn forward_refusal(message: String) -> ApiError {
    let kind = if message.contains("policy") {
        ErrorKind::PermissionDenied
    } else if message == strings::SESSION_FORWARD_NOT_CONNECTED
        || message == strings::SESSION_FORWARD_BUSY
    {
        ErrorKind::Unavailable
    } else {
        ErrorKind::InvalidRequest
    };
    ApiError::new(kind, message)
}
