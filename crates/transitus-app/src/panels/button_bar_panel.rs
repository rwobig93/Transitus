//! The button bar panel: the active bar's buttons, a bar switcher, and import/export.
//!
//! A button either sends a string to the active session or runs a script hook. Strings are
//! parsed when a bar is saved or loaded (`transitus_core::button_bar`), so a click only fills in
//! variables and writes.
//!
//! # Which bar shows
//!
//! [`BarAssignments`] holds a default bar and per-session overrides, in its own file, so
//! assigning a bar never rewrites a session. The switcher sets the override of the active saved
//! session (or the default when the active tab has no saved session, e.g. a quick connect);
//! "Use default" clears the override, "Make default" makes the shown bar the default.
//!
//! # Sending
//!
//! The target is the tab the user is working in, of any kind: the active tab of the focused
//! window, else of the window used most recently ([`ActiveSession::follow`]); the panel names
//! that tab ("Sends to: ...", as the tab strip titles it) while clicks go to it. A button the tab
//! cannot take is greyed out with the reason as its tooltip, and the automation API refuses it
//! with the same reason ([`ButtonGate`]). The "Send to" list can point a click at a broadcast
//! group instead (the groups of the send panel, resolved to the open tabs at click time; more
//! sessions than the send panel's confirmation threshold wait for a confirmation; open tabs of
//! the group that take no text are skipped and named). A click resolves variables once per target session and writes through
//! [`SendSink`] (`Sessions::send`, the same path as typing); targets that are not connected are
//! skipped and named in the notice. A VNC tab is typed into instead: text and key tokens become
//! key events, and characters with no key are counted in the notice. A string with
//! `{delay:...}` is sent chunk by chunk: each
//! chunk is resolved when it is written, and a [`Message::Resume`] task carries the rest across
//! the pause. Strings with prompts first ask for the values in the panel, once per click.
//! While a modal dialog is open a delay that ends writes nothing: the panel holds the rest
//! ([`ModalGate`], told by [`Message::ModalChanged`]) and writes it, in the order the delays
//! ended, when the last modal closes; a click confirmed in the panel's own popup lets the held
//! sends go first. A held send whose tab is gone by then fails as any resumed send does.
//!
//! [`ButtonBarPanel::invoke`] runs a button against a given tab for the automation API, through
//! the same code; it cannot answer prompts, so a button with prompts is refused.
//!
//! # Security
//!
//! Vault references resolve only inside the write to the session (see
//! `transitus_core::variables`); the panel logs `ResolvedString::log_text` and nothing else, and
//! keeps no resolved text. A script hook names a script of the library (`network/backup.lua`);
//! a click starts it in the scripts panel, and importing a bar whose hook names no library
//! script is refused.
//!
//! A click that needs a locked vault asks the user to unlock it ([`UnlockAsk`], the same
//! dialog as connections use) and then resumes each plan at the chunk that needed it, so the
//! text before it is not sent twice. One request covers every target of a click; a plan that
//! was already asked about fails with the notice instead of asking again. The automation
//! [`ButtonBarPanel::invoke`] never asks. A credential that links to an external source is read
//! from it off the UI thread before the chunk that uses it is written ([`Message::Fetched`]);
//! a source the policy blocks fails the send with the policy's notice.
//!
//! # Edits from other processes
//!
//! A second window, a sync tool or a script may write a bar or the assignments file while the
//! panel is open. A [`StoreWatcher`] reports bar files that changed and the assignments file's
//! modified time and length are compared on each [`Message::Tick`]; both reload only what
//! changed. The tick runs only while the panel is visible. A file that cannot be read keeps
//! the copy in memory and is reported once.
//!
//! # Creating bars
//!
//! "Edit bars..." opens the Button bar tab of the profile editors dialog, where bars are created,
//! renamed, duplicated and deleted and the default bar is chosen (its buttons are not editable
//! yet). The dialog writes the stores itself; [`Message::Reload`] reads them again when it
//! closes, and the watcher would catch up within its poll anyway. Bars also arrive through
//! Import (an exported bar copied to the clipboard) and leave through Export.

use std::cell::Cell;
use std::collections::HashSet;
use std::iter;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime};

use iced::futures::future::BoxFuture;
use iced::widget::tooltip::Position;
use iced::widget::{self, column, container, row, scrollable, space, text};
use iced::{Alignment, Element, Length, Subscription, Task, time};
use transitus_core::broadcast::{BroadcastPrefs, SendTarget};
use transitus_core::button_bar::{
    BarAssignments, BarExport, ButtonAction, Chunk, EscapedString, HookTab, NoScriptEngine,
    ScriptHooks, Segment,
};
use transitus_core::logging::Secret;
use transitus_core::model::{
    BroadcastGroup, BroadcastGroupId, ButtonBar, ButtonBarId, CredentialRef, SessionId,
};
use transitus_core::storage::{
    LoadError, Loaded, SingletonStore, StoreChange, StoreWatcher, TypedStore,
};
use transitus_core::variables::{
    DateTime, PromptAnswers, PromptSpec, ResolveError, SecretError, SecretSource, SessionContext,
    Variable, VariableResolver,
};
use transitus_script::api::{ButtonAnswers, SecretGrant};
use transitus_vault::{EntryKind, Opened, SourceError, SourceId, VaultEntry, VaultError};
use zeroize::Zeroizing;

use super::button_gate::{ButtonGate, FocusKind, GroupReach, NoTextTab, Reason};
use super::command_panel::{OpenTabs, PREFS_FILE};
use super::send_sink::{SendSink, SendTabs, TabKind};
use super::{PanelHost, PanelId, Slot};
use crate::automation::tab_needs::TabNeeds;
use crate::dialogs::popup::{self, Popup, PopupButton};
use crate::modal_gate::ModalGate;
use crate::session::Sessions;
use crate::session::spec::SessionKey;
use crate::session::status_bar::ClippedLine;
use crate::session_lock::{ExternalSources, Reader, UnlockHub, VaultSlot, is_source_blocked};
use crate::strings;
use crate::style;
use crate::vnc::input::Refusal;
use crate::vnc::tab::VncTab;
use crate::widgets::key_select::{KeySelect, key_select};
use crate::widgets::named_button::with_reason;
use crate::widgets::ui::ButtonKind;
use crate::window_modes::WindowModes;
use crate::workspace::{Tab, TabId};

const PANEL_ID: &str = "button-bars";
/// The bar picker, the control that takes keyboard focus when the panel is focused (F6).
const PICKER_ID: widget::Id = widget::Id::new("button-bars-picker");
/// Import, the always-enabled button that takes that focus while there is no bar to pick.
const IMPORT_ID: widget::Id = widget::Id::new("button-bars-import");
/// The kind of the popup that asks for the values of a button's prompts.
const PROMPT_POPUP: &str = "button-bars-prompt";
/// The kind of the popup that confirms a send to a group.
const CONFIRM_POPUP: &str = "button-bars-confirm";
/// Rotating backups kept per bar, the same as the other stores.
const MAX_BACKUPS: usize = 5;
/// Rotating backups of the broadcast stores opened for reading.
const BROADCAST_BACKUPS: usize = 3;
/// How often the bar directory is scanned for files written by another process.
const WATCH_POLL: Duration = Duration::from_secs(2);
/// How often the panel applies what the watcher saw, while it is visible.
const TICK: Duration = Duration::from_secs(1);
const TEXT_SIZE: f32 = 12.0;
const GAP: f32 = 4.0;

/// The credential source a vault reference last found locked; the panel's unlock ask unlocks
/// it before the click resumes.
type LockedSource = Arc<Mutex<Option<SourceId>>>;

/// Reads passwords and usernames from the app's vault, one credential at a time, at the moment
/// of writing. A credential that links to an external source is read from it with the vault
/// released; a locked source reads as a locked vault and is remembered for [`BarUnlock`].
#[derive(Default)]
pub struct VaultSecrets {
    vault: VaultSlot,
    locked: LockedSource,
}

impl VaultSecrets {
    pub fn new(vault: VaultSlot) -> Self {
        Self {
            vault,
            locked: LockedSource::default(),
        }
    }

    fn read_error(&self, err: &VaultError) -> SecretError {
        match err {
            VaultError::Locked => SecretError::Locked,
            VaultError::EntryNotFound(_) => SecretError::NotFound,
            VaultError::Source {
                source,
                error: SourceError::Locked,
            } => {
                *self.locked.lock().unwrap_or_else(PoisonError::into_inner) = Some(*source);
                SecretError::Locked
            }
            _ => {
                tracing::warn!(error = %err, "a button's credential could not be read");
                SecretError::Unavailable
            }
        }
    }
}

impl SecretSource for VaultSecrets {
    /// A local entry's password. A link's is fetched off the UI thread before the chunk that
    /// uses it is written ([`LinkReader`]); one that was not reads as unavailable.
    fn password(&self, credential: CredentialRef) -> Result<Secret<String>, SecretError> {
        let vault = self.vault.get().ok_or(SecretError::Unavailable)?;
        let opened = self
            .vault
            .sources()
            .open(&vault, credential)
            .map_err(|err| self.read_error(&err))?;
        let entry = match opened {
            Opened::Local(loaded) => loaded.into_value(),
            Opened::External(_) => {
                tracing::warn!("a button's linked credential was not fetched before the write");
                return Err(SecretError::Unavailable);
            }
        };
        match &entry.kind {
            EntryKind::Password(password) => Ok(Secret::new(password.expose_secret().clone())),
            EntryKind::SshKey { .. } | EntryKind::KeyFileRef(_) => Err(SecretError::NoPassword),
        }
    }

    fn username(&self, credential: CredentialRef) -> Result<Secret<String>, SecretError> {
        let vault = self.vault.get().ok_or(SecretError::Unavailable)?;
        let vault = vault.lock().unwrap_or_else(PoisonError::into_inner);
        vault
            .username(credential)
            .map_err(|err| self.read_error(&err))?
            .map(Secret::new)
            .ok_or(SecretError::NoUsername)
    }

    fn exists(&self, credential: CredentialRef) -> Option<bool> {
        let vault = self.vault.get()?;
        let vault = vault.lock().unwrap_or_else(PoisonError::into_inner);
        vault
            .list_entries()
            .ok()
            .map(|entries| entries.contains(&credential))
    }
}

/// What fetching one linked credential gave the chunk that uses it.
enum LinkRead {
    Password(Secret<String>),
    Failed(SecretError),
    /// The link's source is locked: the panel's unlock ask offers to unlock it.
    Locked(SourceId),
    /// The administrator policy blocks the link's source.
    Blocked,
}

impl LinkRead {
    fn of(read: transitus_vault::Result<Loaded<VaultEntry>>) -> Self {
        match read {
            Ok(loaded) => match loaded.into_value().kind {
                EntryKind::Password(password) => Self::Password(password),
                EntryKind::SshKey { .. } | EntryKind::KeyFileRef(_) => {
                    Self::Failed(SecretError::NoPassword)
                }
            },
            Err(VaultError::Source {
                source,
                error: SourceError::Locked,
            }) => Self::Locked(source),
            Err(err) if is_source_blocked(&err) => Self::Blocked,
            Err(VaultError::Locked) => Self::Failed(SecretError::Locked),
            Err(VaultError::EntryNotFound(_)) => Self::Failed(SecretError::NotFound),
            Err(err) => {
                tracing::warn!(error = %err, "a button's credential could not be read");
                Self::Failed(SecretError::Unavailable)
            }
        }
    }
}

/// The linked credentials one chunk of a plan reads the password of, fetched off the UI thread
/// before the chunk is written, or found blocked. The passwords are wiped when it drops.
struct ChunkLinks {
    /// The chunk of the plan they were read for.
    chunk: usize,
    reads: Vec<(CredentialRef, LinkRead)>,
}

impl ChunkLinks {
    fn get(&self, credential: CredentialRef) -> Option<&LinkRead> {
        self.reads
            .iter()
            .find(|(id, _)| *id == credential)
            .map(|(_, read)| read)
    }
}

/// What a chunk's linked credentials need before it is written.
enum LinkOpening {
    /// Nothing to fetch; `Some` when a link's source is blocked.
    Ready(Option<ChunkLinks>),
    /// Their sources are read off the UI thread first.
    Fetch(BoxFuture<'static, ChunkLinks>),
}

/// Opens the vault credentials a chunk reads the password of, so the links among them are read
/// from their sources off the UI thread (a source may take seconds) before the chunk is
/// written. Local entries are left to [`VaultSecrets`].
struct LinkReader {
    vault: VaultSlot,
    /// Shared with [`VaultSecrets`] and [`BarUnlock`].
    locked: LockedSource,
}

impl LinkReader {
    fn open(&self, chunk: usize, segments: &[Segment], reader: Reader) -> LinkOpening {
        let Some(vault) = self.vault.get() else {
            return LinkOpening::Ready(None);
        };
        let sources = self.vault.sources();
        let mut pending = Vec::new();
        let mut blocked = Vec::new();
        let mut seen = HashSet::new();
        for segment in segments {
            let Segment::Variable(Variable::Vault(id)) = segment else {
                continue;
            };
            if !seen.insert(*id) {
                continue;
            }
            match sources.open(&vault, *id) {
                Ok(Opened::External(fetch)) => pending.push((*id, fetch)),
                Err(err) if is_source_blocked(&err) => blocked.push((*id, LinkRead::Blocked)),
                Ok(Opened::Local(_)) | Err(_) => {}
            }
        }
        // A blocked link fails the chunk whatever the others give.
        if !blocked.is_empty() {
            return LinkOpening::Ready(Some(ChunkLinks {
                chunk,
                reads: blocked,
            }));
        }
        if pending.is_empty() {
            return LinkOpening::Ready(None);
        }
        let sources = sources.clone();
        LinkOpening::Fetch(Box::pin(async move {
            let mut reads = Vec::with_capacity(pending.len());
            for (id, fetch) in pending {
                let read = sources
                    .fetch_off_thread(Arc::clone(&vault), fetch, reader)
                    .await;
                reads.push((id, LinkRead::of(read)));
            }
            ChunkLinks { chunk, reads }
        }))
    }
}

/// The secrets one chunk resolves with: the links read for it, then the vault.
struct ChunkSecrets<'a> {
    vault: &'a dyn SecretSource,
    links: Option<&'a ChunkLinks>,
    locked: Option<&'a LockedSource>,
    /// Set when a password was refused because its source is blocked.
    blocked: Cell<bool>,
}

impl SecretSource for ChunkSecrets<'_> {
    fn password(&self, credential: CredentialRef) -> Result<Secret<String>, SecretError> {
        match self.links.and_then(|links| links.get(credential)) {
            None => self.vault.password(credential),
            Some(LinkRead::Password(password)) => Ok(Secret::new(password.expose_secret().clone())),
            Some(LinkRead::Failed(err)) => Err(*err),
            Some(LinkRead::Locked(source)) => {
                if let Some(locked) = self.locked {
                    *locked.lock().unwrap_or_else(PoisonError::into_inner) = Some(*source);
                }
                Err(SecretError::Locked)
            }
            Some(LinkRead::Blocked) => {
                self.blocked.set(true);
                Err(SecretError::Unavailable)
            }
        }
    }

    fn username(&self, credential: CredentialRef) -> Result<Secret<String>, SecretError> {
        self.vault.username(credential)
    }

    fn exists(&self, credential: CredentialRef) -> Option<bool> {
        self.vault.exists(credential)
    }
}

/// Asks the user to unlock the vault and waits for the answer: the seam that lets a click on a
/// button that needs a locked vault unlock it, and lets tests answer without a dialog.
pub trait UnlockAsk: Send + Sync {
    /// `true` once the vault is unlocked, `false` when the user skipped or nobody can answer.
    fn ask(&self) -> BoxFuture<'static, bool>;
}

impl UnlockAsk for UnlockHub {
    fn ask(&self) -> BoxFuture<'static, bool> {
        let hub = self.clone();
        Box::pin(async move { hub.ask().await })
    }
}

/// The panel's unlock ask: the credential source a reference found locked when there is one,
/// else the vault.
struct BarUnlock {
    vault: UnlockHub,
    sources: ExternalSources,
    locked: LockedSource,
}

impl UnlockAsk for BarUnlock {
    fn ask(&self) -> BoxFuture<'static, bool> {
        let locked = self
            .locked
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        match locked {
            Some(source) => {
                let hub = self.sources.hub().clone();
                Box::pin(async move { hub.ask(source).await })
            }
            None => UnlockAsk::ask(&self.vault),
        }
    }
}

/// The tab a click acts on, pushed by the app whenever tabs or connections change.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActiveSession {
    pub tab: TabId,
    pub focus: FocusKind,
    /// The saved session, `None` for a quick connect.
    pub session: Option<SessionId>,
    /// A VNC tab that is view-only counts as connected: the write says why it is refused.
    pub connected: bool,
    /// What built-in variables resolve against (its clock is set at click time).
    pub context: SessionContext,
}

impl ActiveSession {
    /// The tab the user is working in: the active tab of the window that has focus, else of the
    /// window used most recently, whatever it shows.
    pub fn follow(windows: &WindowModes, sessions: &Sessions) -> Option<Self> {
        SendTabs::new(windows, sessions).session(Self::follow_tab(windows)?)
    }

    fn follow_tab(windows: &WindowModes) -> Option<TabId> {
        windows
            .registry()
            .recent_first()
            .into_iter()
            .filter_map(|window| windows.workspace(window))
            .find_map(|workspace| workspace.active_tab())
            .map(|tab| tab.id())
    }

    /// The session behind `tab`, or `None` when the tab is not a session tab.
    pub fn from_sessions(tab: TabId, sessions: &Sessions) -> Option<Self> {
        let spec = sessions.spec(tab)?;
        let (host, port) = match spec.host_port() {
            Some((host, port)) => (Some(host.to_owned()), Some(port)),
            None => (None, None),
        };
        Some(Self {
            tab,
            focus: FocusKind::of_protocol(spec.protocol()),
            session: match spec.key {
                SessionKey::Saved(id) => Some(id),
                SessionKey::Quick(_) => None,
            },
            connected: sessions.is_connected(tab),
            context: SessionContext {
                session: spec.title.clone(),
                host,
                port,
                user: spec.username().map(str::to_owned),
                now: DateTime::now(),
            },
        })
    }

    /// The session of VNC tab `tab`, connected from the saved session `session` if any.
    pub fn from_vnc(tab: &Tab, vnc: &VncTab, session: Option<SessionId>) -> Self {
        let (host, port) = vnc.host_port();
        Self {
            tab: tab.id(),
            focus: FocusKind::Vnc,
            session,
            connected: vnc.refusal() != Some(Refusal::NotConnected),
            context: SessionContext {
                session: tab.title().to_owned(),
                host: Some(host.to_owned()),
                port: Some(port),
                user: None,
                now: DateTime::now(),
            },
        }
    }
}

/// A string being sent: what is left to write after any pauses. Its `Debug` leaves out the
/// prompt answers, which may be sensitive.
#[derive(Clone)]
pub struct SendPlan {
    tab: TabId,
    kind: TabKind,
    context: SessionContext,
    answers: PromptAnswers,
    text: EscapedString,
    /// Index of the next chunk (see [`EscapedString::chunks`]).
    next: usize,
    /// Set once the user was asked to unlock the vault for this plan: a vault that is locked
    /// again after that fails the send instead of asking a second time.
    asked_unlock: bool,
    /// Who sends: a click, or the automation API, which is never asked anything.
    reader: Reader,
    /// The linked credentials read for chunk `next`, kept only until it is written.
    links: Option<Arc<ChunkLinks>>,
}

impl SendPlan {
    /// A send of `text` to `session`, written as `kind`, every prompt at its default and the
    /// clock read now.
    fn new(session: &ActiveSession, kind: TabKind, text: EscapedString) -> Self {
        let mut context = session.context.clone();
        context.now = DateTime::now();
        Self {
            tab: session.tab,
            kind,
            context,
            answers: PromptAnswers::defaults(&text.prompts()),
            text,
            next: 0,
            asked_unlock: false,
            reader: Reader::Attended,
            links: None,
        }
    }

    /// The plan going on at chunk `next` with nothing read for it yet.
    fn at(&self, next: usize) -> Self {
        Self {
            next,
            links: None,
            ..self.clone()
        }
    }

    /// The plan with the prompts `given` answers set, no dialog involved. A label the string
    /// does not ask is refused; a prompt left out keeps its default only when `given` allows
    /// it. No `given` is no answers and no defaults.
    fn scripted(mut self, given: Option<&ButtonAnswers>) -> Result<Self, InvokeError> {
        let none = ButtonAnswers::default();
        let given = given.unwrap_or(&none);
        let prompts = self.text.prompts();
        if let Some(label) = given
            .labels()
            .find(|label| prompts.iter().all(|prompt| prompt.label != *label))
        {
            return Err(InvokeError::UnknownAnswer(label.to_owned()));
        }
        let unanswered: Vec<String> = prompts
            .iter()
            .filter(|prompt| given.get(&prompt.label).is_none())
            .map(|prompt| prompt.label.clone())
            .collect();
        if !unanswered.is_empty() && !given.use_defaults() {
            return Err(InvokeError::MissingAnswers(unanswered));
        }
        for prompt in &prompts {
            if let Some(value) = given.get(&prompt.label) {
                self.answers.set(&prompt.label, value);
            }
        }
        Ok(self)
    }
}

#[cfg(test)]
impl SendPlan {
    /// `text` to `session` as it resumes after the delay before chunk `next`.
    pub fn resuming(session: &ActiveSession, text: &str, next: usize) -> Self {
        let text = EscapedString::parse(text).expect("parses");
        let kind = session.focus.text_kind().expect("a tab that takes text");
        Self {
            next,
            ..Self::new(session, kind, text)
        }
    }
}

impl std::fmt::Debug for SendPlan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SendPlan")
            .field("tab", &self.tab)
            .field("text", &self.text)
            .field("next", &self.next)
            .finish_non_exhaustive()
    }
}

/// Why a send step stopped.
enum SendError {
    /// The notice to show.
    Failed(String),
    /// The vault is locked: the plan, set to resume at the chunk that needs it (the chunks
    /// before it were already written), can go on once the vault is unlocked.
    VaultLocked(Box<SendPlan>),
    /// The chunk the plan resumes at reads linked credentials: it goes on once the future has
    /// read them off the UI thread ([`ButtonBarPanel::after_fetch`]).
    Fetch(Box<SendPlan>, BoxFuture<'static, ChunkLinks>),
}

impl SendError {
    /// The notice for a caller that does not ask to unlock; a fetch is never one.
    fn into_notice(self) -> String {
        match self {
            Self::Failed(notice) => notice,
            Self::VaultLocked(_) | Self::Fetch(..) => strings::BUTTON_BARS_VAULT_LOCKED.to_owned(),
        }
    }
}

/// One string going to several sessions: a plan per connected target, resolved against that
/// target's own session.
#[derive(Debug)]
pub struct GroupSend {
    plans: Vec<SendPlan>,
    /// The names of the targets that were skipped for not being connected.
    not_connected: Vec<String>,
    /// The names of the targets that were skipped for taking no text.
    no_text: Vec<String>,
}

impl GroupSend {
    /// The sends to `targets`; `no_text` names the tabs of the group that take none, which
    /// the notice reports.
    pub fn plan(text: &EscapedString, targets: &[ActiveSession], no_text: Vec<String>) -> Self {
        let mut send = Self {
            plans: Vec::new(),
            not_connected: Vec::new(),
            no_text,
        };
        for target in targets {
            match target.text_kind() {
                Ok(kind) => send.plans.push(SendPlan::new(target, kind, text.clone())),
                Err(Reason::NotConnected) => {
                    send.not_connected.push(target.context.session.clone());
                }
                Err(_) => send.no_text.push(target.context.session.clone()),
            }
        }
        send
    }

    /// Whether the send reaches more sessions than the send panel lets through unasked.
    fn needs_confirmation(&self, prefs: &BroadcastPrefs) -> bool {
        prefs.needs_confirmation(self.plans.len())
    }

    /// How many of the sessions are VNC or RDP tabs.
    fn desktops(&self) -> usize {
        self.plans
            .iter()
            .filter(|plan| plan.kind != TabKind::Terminal)
            .count()
    }

    /// Whether the click is worth a notice: a single connected target needs none.
    fn is_reported(&self) -> bool {
        self.plans.len() != 1 || !self.not_connected.is_empty() || !self.no_text.is_empty()
    }
}

/// What one send step did: the task that carries the rest after a delay, and how many characters
/// had no key on a VNC tab.
struct Written {
    task: Task<Message>,
    skipped: usize,
}

/// Why [`ButtonBarPanel::invoke`] did not run the button.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InvokeError {
    NoSuchBar,
    NoSuchButton,
    NoSuchTab,
    /// The tab cannot take the button.
    Refused(Reason),
    /// Prompts of the button the call neither answered nor left to their defaults, by label.
    MissingAnswers(Vec<String>),
    /// The call answered a label the button does not ask.
    UnknownAnswer(String),
    /// The string types a vault entry the caller has no grant for.
    VaultDenied,
    Failed(String),
}

/// The prompt or confirmation form shown before a send.
struct Pending {
    button: String,
    prompts: Vec<PromptSpec>,
    /// Typed answers, which may be passwords; wiped when the form ends.
    values: Vec<Zeroizing<String>>,
    send: GroupSend,
    /// Whether the user must confirm the number of sessions after answering the prompts.
    confirm: bool,
}

/// Where a click goes: the session the bar follows, or a broadcast group.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum SendChoice {
    #[default]
    ThisSession,
    Group(BroadcastGroupId, String),
}

impl std::fmt::Display for SendChoice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&strings::button_bars_send_to_label(self))
    }
}

/// An entry of the bar switcher.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BarChoice {
    id: ButtonBarId,
    name: String,
}

impl std::fmt::Display for BarChoice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.name)
    }
}

#[derive(Clone)]
pub enum Message {
    /// A button of the shown bar, by position.
    Pressed(usize),
    BarPicked(BarChoice),
    SendToPicked(SendChoice),
    UseDefault,
    MakeDefault,
    /// A prompt value changed (may be a password: never printed, see `Debug`).
    PromptEdited(usize, String),
    PromptSubmitted,
    /// The send to several sessions was confirmed.
    Confirmed,
    PromptCancelled,
    /// A delay in a string elapsed; write the rest.
    Resume(SendPlan),
    /// The user answered the request to unlock the vault for the plans that waited on it
    /// (`true` once it is unlocked).
    VaultAnswered(Vec<SendPlan>, bool),
    /// The linked credentials of the plan's next chunk were read from their sources; write it.
    Fetched(SendPlan),
    Export,
    Import,
    ClipboardRead(Option<String>),
    DismissNotice,
    /// Time to look for bars and assignments changed by another process.
    Tick,
    /// Open the bar editor (a tab of the profile editors dialog); `App` handles it.
    EditBars,
    /// Open the bar editor on this bar; `App` handles it.
    EditBar(ButtonBarId),
    /// Read every bar and the assignments again, as the bar editor may have changed any of them.
    Reload,
    /// A modal dialog opened (`true`) or the last one closed; `App` sends it.
    ModalChanged(bool),
}

impl std::fmt::Debug for Message {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Pressed(index) => f.debug_tuple("Pressed").field(index).finish(),
            Self::BarPicked(choice) => f.debug_tuple("BarPicked").field(choice).finish(),
            Self::SendToPicked(choice) => f.debug_tuple("SendToPicked").field(choice).finish(),
            Self::UseDefault => f.write_str("UseDefault"),
            Self::MakeDefault => f.write_str("MakeDefault"),
            Self::PromptEdited(index, _) => write!(f, "PromptEdited({index}, <redacted>)"),
            Self::PromptSubmitted => f.write_str("PromptSubmitted"),
            Self::Confirmed => f.write_str("Confirmed"),
            Self::PromptCancelled => f.write_str("PromptCancelled"),
            Self::Resume(plan) => f.debug_tuple("Resume").field(plan).finish(),
            Self::VaultAnswered(plans, unlocked) => f
                .debug_tuple("VaultAnswered")
                .field(plans)
                .field(unlocked)
                .finish(),
            Self::Fetched(plan) => f.debug_tuple("Fetched").field(plan).finish(),
            Self::Export => f.write_str("Export"),
            Self::Import => f.write_str("Import"),
            Self::ClipboardRead(text) => f.debug_tuple("ClipboardRead").field(text).finish(),
            Self::DismissNotice => f.write_str("DismissNotice"),
            Self::Tick => f.write_str("Tick"),
            Self::EditBars => f.write_str("EditBars"),
            Self::EditBar(bar) => f.debug_tuple("EditBar").field(bar).finish(),
            Self::Reload => f.write_str("Reload"),
            Self::ModalChanged(open) => f.debug_tuple("ModalChanged").field(open).finish(),
        }
    }
}

/// The stores the panel persists through.
struct Repo {
    bars: TypedStore<ButtonBar>,
    assignments: SingletonStore<BarAssignments>,
    edits: ExternalEdits,
}

/// A file's modified time and length, `None` when it does not exist.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FileStamp(Option<(SystemTime, u64)>);

impl FileStamp {
    fn of(path: &Path) -> Self {
        Self(
            std::fs::metadata(path)
                .and_then(|meta| meta.modified().map(|modified| (modified, meta.len())))
                .ok(),
        )
    }
}

/// Notices bar and assignment files written by another process.
struct ExternalEdits {
    bars: Option<StoreWatcher<ButtonBar>>,
    assignments: FileStamp,
}

impl ExternalEdits {
    /// Starts watching `bars_dir` and remembers how `assignments` looks now, before anything is
    /// read, so an edit during the first read is not lost.
    fn watch(bars_dir: &Path, assignments: &Path, poll: Duration) -> Self {
        let bars = StoreWatcher::watch(bars_dir, poll)
            .map_err(|err| tracing::warn!(error = %err, "the button bar files cannot be watched"))
            .ok();
        Self {
            bars,
            assignments: FileStamp::of(assignments),
        }
    }

    /// The bar changes seen since the last call.
    fn bar_changes(&self) -> Vec<StoreChange<ButtonBarId>> {
        let Some(watcher) = &self.bars else {
            return Vec::new();
        };
        iter::from_fn(|| watcher.try_recv()).collect()
    }

    /// Whether the assignments file differs from the last one seen or written.
    fn assignments_changed(&mut self, path: &Path) -> bool {
        let now = FileStamp::of(path);
        std::mem::replace(&mut self.assignments, now) != now
    }

    /// Remembers the panel's own write so it is not read back.
    fn assignments_written(&mut self, path: &Path) {
        self.assignments = FileStamp::of(path);
    }
}

impl Drop for ExternalEdits {
    fn drop(&mut self) {
        // Dropping a watcher waits for its poll to end, which must not stall the UI thread.
        if let Some(watcher) = self.bars.take() {
            std::thread::spawn(move || drop(watcher));
        }
    }
}

/// The send panel's stores, read to send to a group: its groups and its confirmation threshold.
struct BroadcastRepo {
    groups: TypedStore<BroadcastGroup>,
    prefs: SingletonStore<BroadcastPrefs>,
}

pub struct ButtonBarPanel {
    repo: Option<Repo>,
    broadcast: Option<BroadcastRepo>,
    bars: Vec<ButtonBar>,
    assignments: BarAssignments,
    active: Option<ActiveSession>,
    /// The title of `active`'s tab as the tab strip shows it.
    target_title: Option<String>,
    /// The open session tabs, to resolve a group to tabs.
    open: OpenTabs,
    /// The open tabs of saved sessions that take no text, to name in a group send.
    no_text: Vec<NoTextTab>,
    /// What the library scripts need of the tab a button run is bound to.
    tab_needs: Arc<TabNeeds>,
    groups: Vec<BroadcastGroup>,
    send_to: SendChoice,
    secrets: Box<dyn SecretSource>,
    /// Where a click asks to unlock a locked vault; `None` without a vault or in tests.
    unlock: Option<Arc<dyn UnlockAsk>>,
    /// The sources and locked-source cell of the vault secrets, for the unlock ask.
    unlock_cell: Option<(ExternalSources, LockedSource)>,
    /// Reads linked credentials off the UI thread before a chunk uses them; `None` without
    /// the app's vault (tests).
    links: Option<LinkReader>,
    hooks: Box<dyn ScriptHooks>,
    pending: Option<Pending>,
    notice: Option<String>,
    /// The text of the unreadable-files notice, cleared again once those files load cleanly.
    unreadable_notice: Option<String>,
    visible: bool,
    /// Sends whose delay ended while a modal dialog was open.
    modal: ModalGate<SendPlan>,
    /// A press or send was attempted since [`take_acted`](Self::take_acted) last asked.
    acted: bool,
}

impl Default for ButtonBarPanel {
    fn default() -> Self {
        Self {
            repo: None,
            broadcast: None,
            bars: Vec::new(),
            assignments: BarAssignments::new(),
            active: None,
            target_title: None,
            open: OpenTabs::default(),
            no_text: Vec::new(),
            tab_needs: Arc::default(),
            groups: Vec::new(),
            send_to: SendChoice::default(),
            secrets: Box::new(VaultSecrets::default()),
            unlock: None,
            unlock_cell: None,
            links: None,
            hooks: Box::new(NoScriptEngine),
            pending: None,
            notice: None,
            unreadable_notice: None,
            visible: false,
            modal: ModalGate::default(),
            acted: false,
        }
    }
}

impl ButtonBarPanel {
    pub fn panel_id() -> PanelId {
        PanelId::new(PANEL_ID)
    }

    #[cfg(test)]
    pub fn target_title(&self) -> Option<&str> {
        self.target_title.as_deref()
    }

    /// How many sends wait for the modal dialogs to close.
    #[cfg(test)]
    pub fn held_sends(&self) -> usize {
        self.modal.held()
    }

    /// Opens the bar stores under `data_dir` and reads every bar; `vault` is where vault
    /// references resolve. The send panel's groups (`data_dir`) and confirmation threshold
    /// (`config_dir`) are read for sends to a group.
    pub fn open(&mut self, config_dir: &Path, data_dir: &Path, vault: VaultSlot) {
        self.open_polling(config_dir, data_dir, vault, WATCH_POLL);
    }

    fn open_polling(
        &mut self,
        config_dir: &Path,
        data_dir: &Path,
        vault: VaultSlot,
        poll: Duration,
    ) {
        let secrets = VaultSecrets::new(vault);
        self.unlock_cell = Some((secrets.vault.sources().clone(), Arc::clone(&secrets.locked)));
        self.links = Some(LinkReader {
            vault: secrets.vault.clone(),
            locked: Arc::clone(&secrets.locked),
        });
        self.secrets = Box::new(secrets);
        self.broadcast = TypedStore::open(data_dir, BROADCAST_BACKUPS)
            .and_then(|groups| {
                SingletonStore::open(config_dir, PREFS_FILE, BROADCAST_BACKUPS)
                    .map(|prefs| BroadcastRepo { groups, prefs })
            })
            .map_err(|err| tracing::warn!(error = %err, "the broadcast stores could not be opened"))
            .ok();
        self.refresh_groups();
        let repo = TypedStore::open(data_dir, MAX_BACKUPS).and_then(|bars| {
            SingletonStore::open(data_dir, BarAssignments::FILE_NAME, MAX_BACKUPS).map(
                |assignments| {
                    let edits = ExternalEdits::watch(bars.dir(), assignments.path(), poll);
                    Repo {
                        bars,
                        assignments,
                        edits,
                    }
                },
            )
        });
        let repo = match repo {
            Ok(repo) => repo,
            Err(err) => {
                tracing::warn!(error = %err, "the button bar stores could not be opened");
                self.notice = Some(strings::button_bars_read_error(&err));
                return;
            }
        };
        let mut skipped = 0;
        for id in repo.bars.list().unwrap_or_default() {
            match repo.bars.load(id) {
                Ok(loaded) => self.bars.push(loaded.into_value()),
                Err(err) => {
                    skipped += 1;
                    tracing::warn!(error = %err, "a button bar file could not be read");
                }
            }
        }
        match repo.assignments.load() {
            Ok(loaded) => self.assignments = loaded.into_value(),
            Err(LoadError::NotFound(_)) => {}
            Err(err) => {
                tracing::warn!(error = %err, "the button bar assignments could not be read");
                skipped += 1;
            }
        }
        if skipped > 0 {
            self.show_unreadable(strings::button_bars_read_error(&format_args!(
                "{skipped} file(s) could not be read"
            )));
        }
        self.sort_bars();
        self.repo = Some(repo);
    }

    /// Where a click asks the user to unlock the vault, or the credential source a reference
    /// found locked (once the panel is open); without it a locked vault just says so.
    pub fn set_unlock(&mut self, hub: UnlockHub) {
        self.unlock = Some(match self.unlock_cell.clone() {
            Some((sources, locked)) => Arc::new(BarUnlock {
                vault: hub,
                sources,
                locked,
            }),
            None => Arc::new(hub),
        });
    }

    /// Replaces the script engine (the library hooks, set by `Automation::open`).
    pub fn set_hooks(&mut self, hooks: Box<dyn ScriptHooks>) {
        self.hooks = hooks;
    }

    /// The tab clicks act on; `None` when no tab is open.
    pub fn set_active(&mut self, active: Option<ActiveSession>) {
        self.active = active;
    }

    /// The name the target tab has in the tab strip, shown while clicks go to that session.
    pub fn set_target_title(&mut self, title: Option<String>) {
        self.target_title = title;
    }

    /// The open session tabs a group resolves against.
    pub fn set_open(&mut self, open: OpenTabs) {
        self.open = open;
    }

    /// The open tabs of saved sessions that take no text, which a send to a group skips and names.
    pub fn set_no_text(&mut self, tabs: Vec<NoTextTab>) {
        self.no_text = tabs;
    }

    /// What the scripts of [`Self::hook_names`] need of their tab; a script not listed is
    /// taken to run anywhere.
    pub fn set_tab_needs(&mut self, needs: Arc<TabNeeds>) {
        self.tab_needs = needs;
    }

    /// The scripts the buttons of every bar run, each once.
    pub fn hook_names(&self) -> Vec<String> {
        let mut names: Vec<String> = self
            .bars
            .iter()
            .flat_map(|bar| &bar.buttons)
            .filter_map(|button| match &button.action {
                ButtonAction::RunScriptHook(hook) => Some(hook.0.clone()),
                ButtonAction::SendString(_) => None,
            })
            .collect();
        names.sort();
        names.dedup();
        names
    }

    /// The names of the open tabs of group `id` that take no text.
    fn group_no_text(&self, id: BroadcastGroupId) -> Vec<String> {
        let Some(group) = self.groups.iter().find(|group| group.id == id) else {
            return Vec::new();
        };
        self.no_text
            .iter()
            .filter(|tab| group.session_ids.contains(&tab.session))
            .map(|tab| tab.title.clone())
            .collect()
    }

    /// What a click reaches when the "Send to" choice is a group, `None` for the focused tab.
    fn group_reach(&self) -> Option<GroupReach> {
        let SendChoice::Group(id, _) = &self.send_to else {
            return None;
        };
        let takes = SendTarget::Group(*id)
            .resolve(&self.open.context, &self.groups, &HashSet::new())
            .len();
        Some(GroupReach {
            takes,
            skipped: self.group_no_text(*id).len(),
        })
    }

    /// The rule for what the buttons can do now.
    fn gate(&self) -> ButtonGate<'_> {
        ButtonGate::new(self.active.as_ref(), &self.tab_needs).sending_to(self.group_reach())
    }

    /// Reads the send panel's groups again; a chosen group that is gone falls back to the
    /// session.
    pub fn refresh_groups(&mut self) {
        let Some(repo) = &self.broadcast else {
            return;
        };
        self.groups = repo
            .groups
            .list()
            .unwrap_or_default()
            .into_iter()
            .filter_map(|id| repo.groups.load(id).ok())
            .map(|loaded| loaded.into_value())
            .collect();
        self.groups.sort_by(|a, b| a.name.cmp(&b.name));
        if let SendChoice::Group(id, _) = &self.send_to
            && !self.groups.iter().any(|group| group.id == *id)
        {
            self.send_to = SendChoice::ThisSession;
        }
    }

    /// The send panel's preferences as saved; the defaults when they cannot be read.
    fn broadcast_prefs(&self) -> BroadcastPrefs {
        self.broadcast
            .as_ref()
            .and_then(|repo| repo.prefs.load().ok())
            .map(|loaded| loaded.into_value().sanitized())
            .unwrap_or_default()
    }

    /// The sessions of group `id` that are open, connected or not.
    fn group_members(&self, id: BroadcastGroupId, sink: &dyn SendSink) -> Vec<ActiveSession> {
        SendTarget::Group(id)
            .resolve(&self.open.context, &self.groups, &HashSet::new())
            .into_iter()
            .filter_map(|tab| sink.session(tab))
            .collect()
    }

    /// The bar the active session shows: its override, else the default, else the first bar.
    pub fn shown(&self) -> Option<&ButtonBar> {
        let session = self.active.as_ref().and_then(|active| active.session);
        self.assignments
            .bar_for(session)
            .and_then(|id| self.bars.iter().find(|bar| bar.id == id))
            .or_else(|| self.bars.first())
    }

    fn sort_bars(&mut self) {
        self.bars
            .sort_by_cached_key(|bar| (bar.name.to_lowercase(), bar.id.0));
    }

    /// Ticks while the panel is visible; a hidden panel has no subscription and does no work.
    pub fn subscription(&self) -> Subscription<Message> {
        if self.visible && self.repo.is_some() {
            time::every(TICK).map(|_| Message::Tick)
        } else {
            Subscription::none()
        }
    }

    /// Applies the bars and assignments another process changed since the last tick.
    fn reload_external(&mut self) {
        let Some(repo) = &mut self.repo else {
            return;
        };
        let changes = repo.edits.bar_changes();
        let assignments = repo.edits.assignments_changed(repo.assignments.path());
        self.apply_changes(changes, assignments);
    }

    /// Reads every bar and the assignments again. The changes the watcher has seen so far and
    /// the assignments' file stamp are taken as read, so what the bar editor saved is not
    /// applied a second time.
    fn reload(&mut self) {
        let Some(repo) = &mut self.repo else {
            return;
        };
        let _seen = repo.edits.bar_changes();
        repo.edits.assignments_written(repo.assignments.path());
        let listed = repo.bars.list().unwrap_or_default();
        self.bars.retain(|bar| listed.contains(&bar.id));
        let changes = listed.into_iter().map(StoreChange::Changed).collect();
        self.apply_changes(changes, true);
    }

    fn apply_changes(&mut self, changes: Vec<StoreChange<ButtonBarId>>, assignments: bool) {
        let Some(repo) = &self.repo else {
            return;
        };
        let mut unreadable = 0;
        let mut clean = false;
        for change in changes {
            match change {
                StoreChange::Changed(id) => match repo.bars.load(id) {
                    Ok(loaded) if !loaded.used_backup() => {
                        clean = true;
                        let bar = loaded.into_value();
                        match self.bars.iter_mut().find(|known| known.id == id) {
                            Some(known) => *known = bar,
                            None => self.bars.push(bar),
                        }
                    }
                    Ok(_) | Err(LoadError::CorruptNoBackup { .. }) => {
                        unreadable += 1;
                        tracing::warn!("a changed button bar file could not be read");
                    }
                    Err(LoadError::NotFound(_)) => self.bars.retain(|known| known.id != id),
                },
                StoreChange::Removed(id) => self.bars.retain(|known| known.id != id),
            }
        }
        if assignments {
            match repo.assignments.load() {
                Ok(loaded) if !loaded.used_backup() => {
                    clean = true;
                    self.assignments = loaded.into_value();
                }
                Err(LoadError::NotFound(_)) => self.assignments = BarAssignments::new(),
                Ok(_) | Err(LoadError::CorruptNoBackup { .. }) => {
                    unreadable += 1;
                    tracing::warn!("the changed button bar assignments could not be read");
                }
            }
        }
        self.sort_bars();
        if unreadable > 0 {
            self.show_unreadable(strings::button_bars_read_error(&format_args!(
                "{unreadable} changed file(s) could not be read"
            )));
        } else if clean {
            self.clear_unreadable();
        }
    }

    fn show_unreadable(&mut self, text: String) {
        self.notice = Some(text.clone());
        self.unreadable_notice = Some(text);
    }

    /// Clears the unreadable-files notice only; a notice that replaced it stays.
    fn clear_unreadable(&mut self) {
        let Some(text) = self.unreadable_notice.take() else {
            return;
        };
        if self.notice.as_ref() == Some(&text) {
            self.notice = None;
        }
    }

    /// Shows `notice` as the answer to a press that the app, not the panel, found it could not
    /// carry out.
    pub fn set_notice(&mut self, notice: String) {
        self.notice = Some(notice);
    }

    #[cfg(test)]
    pub fn notice(&self) -> Option<&str> {
        self.notice.as_deref()
    }

    /// The id of the bar called `name`.
    #[cfg(test)]
    pub fn bar_id_named(&self, name: &str) -> Option<ButtonBarId> {
        self.bars
            .iter()
            .find(|bar| bar.name == name)
            .map(|bar| bar.id)
    }

    /// Whether an action was attempted since the last call; the app then tells the dock, which
    /// closes the drawer when the user asked for that.
    pub fn take_acted(&mut self) -> bool {
        std::mem::take(&mut self.acted)
    }

    pub fn update(&mut self, message: Message, sink: &dyn SendSink) -> Task<Message> {
        match message {
            Message::Tick => self.reload_external(),
            Message::Reload => self.reload(),
            // `App` opens the dialog before the panel sees these.
            Message::EditBars | Message::EditBar(_) => {}
            Message::Pressed(index) => return self.press(index, sink),
            Message::BarPicked(choice) => {
                match self.active.as_ref().and_then(|active| active.session) {
                    Some(session) => self.assignments.set_override(session, choice.id),
                    None => self.assignments.default_bar = Some(choice.id),
                }
                self.save_assignments();
            }
            Message::SendToPicked(choice) => self.send_to = choice,
            Message::UseDefault => {
                if let Some(session) = self.active.as_ref().and_then(|active| active.session) {
                    self.assignments.clear_override(session);
                    self.save_assignments();
                }
            }
            Message::MakeDefault => {
                if let Some(id) = self.shown().map(|bar| bar.id) {
                    self.assignments.default_bar = Some(id);
                    self.save_assignments();
                }
            }
            Message::PromptEdited(index, value) => {
                if let Some(slot) = self
                    .pending
                    .as_mut()
                    .and_then(|pending| pending.values.get_mut(index))
                {
                    // The old text is wiped as it is replaced; the new text moves in unchanged.
                    *slot = Zeroizing::new(value);
                }
            }
            Message::PromptSubmitted => {
                if let Some(mut pending) = self.pending.take() {
                    for plan in &mut pending.send.plans {
                        for (prompt, value) in pending.prompts.iter().zip(&pending.values) {
                            plan.answers.set(&prompt.label, value);
                        }
                    }
                    if pending.confirm {
                        // The answers are in the plans; the form now only asks to go on.
                        pending.prompts.clear();
                        pending.values.clear();
                        self.pending = Some(pending);
                        return self.question_focus();
                    } else {
                        return self.deliver_after_held(pending.send, sink);
                    }
                }
            }
            Message::Confirmed => {
                if self.pending.as_ref().is_some_and(|p| p.prompts.is_empty())
                    && let Some(pending) = self.pending.take()
                {
                    return self.deliver_after_held(pending.send, sink);
                }
            }
            Message::PromptCancelled => self.pending = None,
            Message::Resume(plan) => {
                if let Some(plan) = self.modal.admit(plan) {
                    return self.run(plan, sink);
                }
            }
            Message::ModalChanged(open) => {
                let released = self.modal.set_open(open);
                return Task::batch(released.into_iter().map(|plan| self.run(plan, sink)));
            }
            Message::VaultAnswered(plans, true) => {
                return Task::batch(plans.into_iter().map(|mut plan| {
                    plan.asked_unlock = true;
                    self.run(plan, sink)
                }));
            }
            Message::VaultAnswered(_, false) => {
                self.notice = Some(strings::BUTTON_BARS_VAULT_LOCKED.to_owned());
            }
            // Written as a resumed send is: held while a modal dialog is open.
            Message::Fetched(plan) => {
                if let Some(plan) = self.modal.admit(plan) {
                    return self.run(plan, sink);
                }
            }
            Message::Export => return self.export(),
            Message::Import => return iced::clipboard::read().map(Message::ClipboardRead),
            Message::ClipboardRead(text) => self.import(text),
            Message::DismissNotice => self.notice = None,
        }
        Task::none()
    }

    fn press(&mut self, index: usize, sink: &dyn SendSink) -> Task<Message> {
        let Some(button) = self.shown().and_then(|bar| bar.buttons.get(index)).cloned() else {
            return Task::none();
        };
        self.notice = None;
        self.refresh_groups();
        if let Err(reason) = self.gate().check(&button.action) {
            self.notice = Some(strings::button_bars_refusal(reason).to_owned());
            return Task::none();
        }
        match button.action {
            ButtonAction::RunScriptHook(hook) => {
                // The run is bound to the tab the bar acts on, the one a text would go to.
                let tab = self.active.as_ref().map(|active| HookTab(active.tab.get()));
                let ran = self
                    .hooks
                    .run(&hook, &button.hook_args, button.hook_ask, tab);
                self.acted = true;
                if let Err(err) = ran {
                    self.notice = Some(strings::button_bars_hook_error(&err));
                }
                Task::none()
            }
            ButtonAction::SendString(text) => self.press_string(button.label, text, sink),
        }
    }

    /// Sends `text` to the sessions the "Send to" choice names, after any prompts and, for a
    /// group, the confirmation.
    fn press_string(
        &mut self,
        label: String,
        text: EscapedString,
        sink: &dyn SendSink,
    ) -> Task<Message> {
        let (members, no_text) = match &self.send_to {
            SendChoice::ThisSession => (self.active.iter().cloned().collect(), Vec::new()),
            SendChoice::Group(id, _) => (self.group_members(*id, sink), self.group_no_text(*id)),
        };
        if matches!(self.send_to, SendChoice::ThisSession)
            && let Some(script) = members.iter().find_map(|member| sink.held_by(member.tab))
        {
            self.notice = Some(strings::scripts_tab_busy(&script));
            return Task::none();
        }
        let send = GroupSend::plan(&text, &members, no_text);
        if send.plans.is_empty() {
            self.notice = Some(match &self.send_to {
                SendChoice::ThisSession => strings::button_bars_refusal(Reason::NoTab).to_owned(),
                SendChoice::Group(..) if members.is_empty() && send.no_text.is_empty() => {
                    strings::button_bars_refusal(Reason::GroupNotOpen).to_owned()
                }
                SendChoice::Group(..) => {
                    strings::button_bars_group_sent(0, &send.not_connected, &send.no_text, None)
                }
            });
            return Task::none();
        }
        let confirm = matches!(self.send_to, SendChoice::Group(..))
            && send.needs_confirmation(&self.broadcast_prefs());
        let prompts = text.prompts();
        if prompts.is_empty() && !confirm {
            return self.deliver(send, sink);
        }
        self.pending = Some(Pending {
            button: label,
            values: prompts
                .iter()
                .map(|prompt| Zeroizing::new(prompt.default.clone()))
                .collect(),
            prompts,
            send,
            confirm,
        });
        self.question_focus()
    }

    /// Focuses what the open question starts on: the first field of the prompts, or Cancel of
    /// the confirmation, so a stray Enter sends nothing.
    fn question_focus(&self) -> Task<Message> {
        match &self.pending {
            Some(pending) if pending.prompts.is_empty() => popup::focus(CONFIRM_POPUP),
            Some(_) => widget::operation::focus(Self::prompt_field_id(0)),
            None => Task::none(),
        }
    }

    fn prompt_field_id(index: usize) -> widget::Id {
        widget::Id::from(format!("button-bars-prompt-{index}"))
    }

    /// Runs the button `index` of bar `bar` against `tab` for the automation API. `answers`
    /// answers the prompts of a string without asking (see [`SendPlan::scripted`]; script
    /// buttons have none). A string that types a vault entry `vault` does not allow is refused
    /// before anything is sent or read from the vault. The task carries the part of a string
    /// after a delay.
    pub fn invoke(
        &mut self,
        tab: TabId,
        bar: ButtonBarId,
        index: u32,
        answers: Option<&ButtonAnswers>,
        vault: &dyn SecretGrant,
        sink: &dyn SendSink,
    ) -> Result<Task<Message>, InvokeError> {
        let button = self
            .bars
            .iter()
            .find(|candidate| candidate.id == bar)
            .ok_or(InvokeError::NoSuchBar)?
            .buttons
            .get(index as usize)
            .ok_or(InvokeError::NoSuchButton)?
            .clone();
        let session = sink.session(tab).ok_or(InvokeError::NoSuchTab)?;
        ButtonGate::new(Some(&session), &self.tab_needs)
            .check(&button.action)
            .map_err(InvokeError::Refused)?;
        match button.action {
            ButtonAction::RunScriptHook(hook) => {
                if let Some(label) = answers.and_then(|answers| answers.labels().next()) {
                    return Err(InvokeError::UnknownAnswer(label.to_owned()));
                }
                self.hooks
                    .run(
                        &hook,
                        &button.hook_args,
                        button.hook_ask,
                        Some(HookTab(tab.get())),
                    )
                    .map(|()| Task::none())
                    .map_err(|err| InvokeError::Failed(strings::button_bars_hook_error(&err)))
            }
            ButtonAction::SendString(text) => {
                if text.credentials().into_iter().any(|id| !vault.allows(id)) {
                    return Err(InvokeError::VaultDenied);
                }
                let kind = session.text_kind().map_err(InvokeError::Refused)?;
                let mut plan = SendPlan::new(&session, kind, text).scripted(answers)?;
                plan.reader = Reader::Unattended;
                match self.advance(&plan, sink) {
                    Ok(written) => Ok(written.task),
                    Err(SendError::Fetch(plan, fetch)) => Ok(Self::after_fetch(*plan, fetch)),
                    Err(err) => Err(InvokeError::Failed(err.into_notice())),
                }
            }
        }
    }

    /// [`deliver`](Self::deliver) for a click answered in the panel's own popup, which is a
    /// modal itself: the sends held behind it are written first, so they cannot land after
    /// this click's first chunk.
    fn deliver_after_held(&mut self, send: GroupSend, sink: &dyn SendSink) -> Task<Message> {
        let mut tasks: Vec<_> = self
            .modal
            .take_held()
            .into_iter()
            .map(|plan| self.run(plan, sink))
            .collect();
        tasks.push(self.deliver(send, sink));
        Task::batch(tasks)
    }

    /// Starts every plan of `send` and reports how it went when more than one session is
    /// involved or one was skipped.
    fn deliver(&mut self, send: GroupSend, sink: &dyn SendSink) -> Task<Message> {
        self.acted = true;
        let (mut tasks, mut failure, mut failed, mut skipped) = (Vec::new(), None, 0, 0);
        let (mut locked, mut fetching) = (Vec::new(), false);
        for plan in &send.plans {
            match self.advance(plan, sink) {
                Ok(written) => {
                    tasks.push(written.task);
                    skipped = skipped.max(written.skipped);
                }
                Err(SendError::Failed(err)) => {
                    failed += 1;
                    failure = Some(err);
                }
                Err(SendError::VaultLocked(plan)) => locked.push(*plan),
                Err(SendError::Fetch(plan, fetch)) => {
                    fetching = true;
                    tasks.push(Self::after_fetch(*plan, fetch));
                }
            }
        }
        // The count is reported only when nothing waits on the vault or a credential source:
        // those sends finish later.
        self.notice = if send.is_reported() && locked.is_empty() && !fetching {
            Some(strings::button_bars_group_sent(
                send.plans.len() - failed,
                &send.not_connected,
                &send.no_text,
                failure.as_deref(),
            ))
        } else {
            failure
        };
        self.note_skipped(skipped);
        if !locked.is_empty() {
            tasks.push(self.ask_unlock(locked));
        }
        Task::batch(tasks)
    }

    /// One request to unlock the vault for every plan that waits on it; the answer comes back
    /// as [`Message::VaultAnswered`].
    fn ask_unlock(&self, plans: Vec<SendPlan>) -> Task<Message> {
        match &self.unlock {
            Some(unlock) => Task::perform(unlock.ask(), move |unlocked| {
                Message::VaultAnswered(plans, unlocked)
            }),
            None => Task::none(),
        }
    }

    /// Adds to the notice that characters had no key on a VNC or RDP tab.
    fn note_skipped(&mut self, skipped: usize) {
        if skipped == 0 {
            return;
        }
        let note = strings::desktop_keys_skipped(skipped);
        self.notice = Some(match self.notice.take() {
            Some(notice) => format!("{notice}; {note}"),
            None => note,
        });
    }

    /// Writes the plan's chunks from `plan.next`; a delay ends the call with the task that
    /// resumes after it.
    fn run(&mut self, plan: SendPlan, sink: &dyn SendSink) -> Task<Message> {
        match self.advance(&plan, sink) {
            Ok(written) => {
                self.note_skipped(written.skipped);
                written.task
            }
            Err(SendError::Failed(notice)) => {
                self.notice = Some(notice);
                Task::none()
            }
            Err(SendError::VaultLocked(plan)) => self.ask_unlock(vec![*plan]),
            Err(SendError::Fetch(plan, fetch)) => Self::after_fetch(*plan, fetch),
        }
    }

    /// The task that reads `plan`'s linked credentials off the UI thread and comes back as
    /// [`Message::Fetched`] to write the chunk that needs them.
    fn after_fetch(plan: SendPlan, fetch: BoxFuture<'static, ChunkLinks>) -> Task<Message> {
        Task::perform(fetch, move |links| {
            Message::Fetched(SendPlan {
                links: Some(Arc::new(links)),
                ..plan
            })
        })
    }

    fn advance(&self, plan: &SendPlan, sink: &dyn SendSink) -> Result<Written, SendError> {
        let chunks = plan.text.chunks();
        let mut skipped = 0;
        for (index, chunk) in chunks.iter().enumerate().skip(plan.next) {
            match chunk {
                Chunk::Delay(delay) => {
                    return Ok(Written {
                        task: sleep(*delay, plan.at(index + 1)),
                        skipped,
                    });
                }
                Chunk::Write(segments) => skipped += self.write(plan, index, segments, sink)?,
            }
        }
        Ok(Written {
            task: Task::none(),
            skipped,
        })
    }

    /// Resolves the chunk `index` (`segments`) and hands it to the session; the only place a
    /// secret is read. A VNC tab is typed into, and the number of characters it had no key for
    /// comes back. A tab a script run holds, or a locked vault, stops the chunk before anything
    /// of it is written; so does a linked credential not read yet, which is read off the UI
    /// thread first ([`SendError::Fetch`]).
    fn write(
        &self,
        plan: &SendPlan,
        index: usize,
        segments: &[Segment],
        sink: &dyn SendSink,
    ) -> Result<usize, SendError> {
        if let Some(script) = sink.held_by(plan.tab) {
            return Err(SendError::Failed(strings::scripts_tab_busy(&script)));
        }
        let decided;
        let links = match plan.links.as_deref().filter(|links| links.chunk == index) {
            Some(links) => Some(links),
            None => match self
                .links
                .as_ref()
                .map(|reader| reader.open(index, segments, plan.reader))
            {
                None | Some(LinkOpening::Ready(None)) => None,
                Some(LinkOpening::Ready(Some(blocked))) => {
                    decided = blocked;
                    Some(&decided)
                }
                Some(LinkOpening::Fetch(fetch)) => {
                    return Err(SendError::Fetch(Box::new(plan.at(index)), fetch));
                }
            },
        };
        let secrets = ChunkSecrets {
            vault: &*self.secrets,
            links,
            locked: self.links.as_ref().map(|reader| &reader.locked),
            blocked: Cell::new(false),
        };
        let resolved = VariableResolver {
            context: &plan.context,
            secrets: &secrets,
            answers: &plan.answers,
        }
        .resolve(segments)
        .map_err(|err| self.resolve_failure(plan, index, &err, secrets.blocked.get()))?;
        tracing::debug!(tab = ?plan.tab, sent = resolved.log_text(), "button bar text sent");
        match plan.kind {
            TabKind::Terminal => resolved
                .write_with(|bytes| sink.send(plan.tab, bytes))
                .then_some(0)
                .ok_or_else(|| SendError::Failed(strings::BUTTON_BARS_SEND_FAILED.to_owned())),
            TabKind::Vnc | TabKind::Rdp => resolved
                .write_pieces_with(|pieces| sink.type_pieces(plan.tab, pieces))
                .map_err(|refusal| {
                    let rdp = plan.kind == TabKind::Rdp;
                    SendError::Failed(strings::desktop_send_refused(rdp, refusal))
                }),
        }
    }

    /// A locked vault asks a click's user to unlock it, once per plan; a source the policy
    /// blocks (`blocked`) says so; any other failure is a notice.
    fn resolve_failure(
        &self,
        plan: &SendPlan,
        chunk: usize,
        err: &ResolveError,
        blocked: bool,
    ) -> SendError {
        if blocked {
            return SendError::Failed(strings::CREDENTIAL_SOURCE_BLOCKED.to_owned());
        }
        let locked = matches!(
            err,
            ResolveError::Secret {
                source: SecretError::Locked,
                ..
            }
        );
        if locked && self.unlock.is_some() && !plan.asked_unlock && plan.reader == Reader::Attended
        {
            SendError::VaultLocked(Box::new(plan.at(chunk)))
        } else {
            SendError::Failed(strings::button_bars_resolve_error(err))
        }
    }

    fn export(&mut self) -> Task<Message> {
        let Some(bar) = self.shown() else {
            return Task::none();
        };
        match BarExport::from_bars([bar]).to_toml() {
            Ok(text) => {
                self.notice = Some(strings::BUTTON_BARS_EXPORTED.to_owned());
                iced::clipboard::write(text)
            }
            Err(err) => {
                self.notice = Some(strings::button_bars_export_error(&err));
                Task::none()
            }
        }
    }

    fn import(&mut self, text: Option<String>) {
        let Some(text) = text.filter(|text| !text.trim().is_empty()) else {
            self.notice = Some(strings::BUTTON_BARS_NOTHING_TO_IMPORT.to_owned());
            return;
        };
        let imported = match BarExport::import(&text, &*self.hooks) {
            Ok(bars) => bars,
            Err(err) => {
                self.notice = Some(strings::button_bars_import_error(&err));
                return;
            }
        };
        let count = imported.len();
        let missing = self.missing_credentials(&imported);
        for bar in imported {
            if let Err(err) = self.save_bar(&bar) {
                self.notice = Some(err);
                return;
            }
            if self.assignments.default_bar.is_none() {
                self.assignments.default_bar = Some(bar.id);
                self.save_assignments();
            }
            self.bars.push(bar);
        }
        self.sort_bars();
        let imported = strings::button_bars_imported(count);
        self.notice = Some(if missing == 0 {
            imported
        } else {
            format!(
                "{imported}; {}",
                strings::button_bars_imported_missing(missing)
            )
        });
    }

    /// How many credentials the buttons of `bars` use that the vault does not hold; none are
    /// counted when there is no vault to ask.
    fn missing_credentials(&self, bars: &[ButtonBar]) -> usize {
        let mut used: Vec<CredentialRef> = Vec::new();
        for button in bars.iter().flat_map(|bar| &bar.buttons) {
            if let ButtonAction::SendString(text) = &button.action {
                for credential in text.credentials() {
                    if !used.contains(&credential) {
                        used.push(credential);
                    }
                }
            }
        }
        used.into_iter()
            .filter(|credential| self.secrets.exists(*credential) == Some(false))
            .count()
    }

    fn save_bar(&self, bar: &ButtonBar) -> Result<(), String> {
        let repo = self
            .repo
            .as_ref()
            .ok_or_else(|| strings::button_bars_store_error(&"the bar store is not open"))?;
        repo.bars
            .save(bar)
            .map_err(|err| strings::button_bars_store_error(&err))
    }

    fn save_assignments(&mut self) {
        let result = match &mut self.repo {
            Some(repo) => {
                let saved = repo
                    .assignments
                    .save(&self.assignments)
                    .map_err(|err| strings::button_bars_store_error(&err));
                repo.edits.assignments_written(repo.assignments.path());
                saved
            }
            None => Err(strings::button_bars_store_error(
                &"the bar store is not open",
            )),
        };
        if let Err(notice) = result {
            self.notice = Some(notice);
        }
    }

    /// The control F6 focuses: the bar picker, or Import when there is no bar to pick (a list
    /// with no options is not focusable).
    fn focus_target(&self) -> widget::Id {
        if self.bars.is_empty() {
            IMPORT_ID
        } else {
            PICKER_ID
        }
    }

    fn content(&self) -> Element<'_, Message> {
        let mut body = column![self.switcher()].spacing(GAP);
        if let Some(line) = self.target_line() {
            body = body.push(line);
        }
        if let Some(notice) = &self.notice {
            body = body.push(
                container(
                    row![
                        text(notice.as_str()).size(TEXT_SIZE).width(Length::Fill),
                        ButtonKind::Secondary
                            .compact(strings::BUTTON_BARS_DISMISS)
                            .on_press(Message::DismissNotice),
                    ]
                    .spacing(GAP)
                    .align_y(Alignment::Center),
                )
                .padding(GAP)
                .width(Length::Fill)
                .style(style::card),
            );
        }
        body = match self.shown() {
            Some(bar) => body.push(self.buttons(bar)),
            None => body.push(text(strings::BUTTON_BARS_EMPTY).size(TEXT_SIZE)),
        };
        body.width(Length::Fill).height(Length::Fill).into()
    }

    /// The bar selection: every bar, the shown one chosen. The drawer's carries `PICKER_ID`; a
    /// second one on screen must not, or focusing the picker would be ambiguous.
    fn bar_select(
        &self,
        id: Option<widget::Id>,
    ) -> KeySelect<'_, BarChoice, Vec<BarChoice>, BarChoice, Message> {
        let choices: Vec<BarChoice> = self
            .bars
            .iter()
            .map(|bar| BarChoice {
                id: bar.id,
                name: bar.name.clone(),
            })
            .collect();
        let selected = self
            .shown()
            .and_then(|shown| choices.iter().find(|choice| choice.id == shown.id).cloned());
        let select = key_select(choices, selected, Message::BarPicked)
            .placeholder(strings::BUTTON_BARS_CHOOSE)
            .text_size(TEXT_SIZE);
        match id {
            Some(id) => select.id(id),
            None => select,
        }
    }

    /// The bar select with the buttons that act on the shown bar.
    fn switcher(&self) -> Element<'_, Message> {
        let shown = self.shown();
        let tip = shown.map(|bar| strings::button_bars_edit_bar_tip(&bar.name));
        row![
            self.bar_select(Some(PICKER_ID)).width(Length::Fill),
            ButtonKind::Secondary
                .compact(strings::BUTTON_BARS_MAKE_DEFAULT)
                .on_press_maybe(shown.map(|_| Message::MakeDefault)),
            with_reason(
                ButtonKind::Secondary
                    .compact(strings::BUTTON_BARS_EDIT_BAR)
                    .on_press_maybe(shown.map(|bar| Message::EditBar(bar.id))),
                tip.as_deref(),
                Position::Bottom,
            ),
        ]
        .spacing(GAP)
        .align_y(Alignment::Center)
        .into()
    }

    /// The tab the buttons follow and, when groups exist, the choice of where a button sends to.
    fn target_line(&self) -> Option<Element<'_, Message>> {
        // A group decides its own targets, so the line only names the followed tab.
        let target = (self.send_to == SendChoice::ThisSession)
            .then_some(self.target_title.as_ref())
            .flatten()
            .map(|title| {
                ClippedLine::new(strings::button_bars_target(title), TEXT_SIZE)
                    .style(crate::theme::secondary_text)
                    .view()
            });
        let send_to = (!self.groups.is_empty()).then(|| {
            let options = iter::once(SendChoice::ThisSession)
                .chain(
                    self.groups
                        .iter()
                        .map(|group| SendChoice::Group(group.id, group.name.clone())),
                )
                .collect::<Vec<_>>();
            row![
                text(strings::BUTTON_BARS_SEND_TO).size(TEXT_SIZE),
                key_select(options, Some(self.send_to.clone()), Message::SendToPicked)
                    .text_size(TEXT_SIZE),
            ]
            .spacing(GAP)
            .align_y(Alignment::Center)
        });
        if target.is_none() && send_to.is_none() {
            return None;
        }
        let line = row![]
            .spacing(GAP)
            .align_y(Alignment::Center)
            .push(target.unwrap_or_else(|| space::horizontal().into()))
            .extend(send_to.map(Element::from));
        Some(line.into())
    }

    fn buttons<'a>(&'a self, bar: &'a ButtonBar) -> Element<'a, Message> {
        if bar.buttons.is_empty() {
            return text(strings::BUTTON_BARS_EMPTY_BAR).size(TEXT_SIZE).into();
        }
        // The list runs down and continues in the next column to the right once the drawer is
        // too short, so only the horizontal rail is needed.
        let rail = scrollable::Scrollbar::new();
        style::scroll(
            column(self.button_items(bar))
                .spacing(GAP)
                .wrap()
                .horizontal_spacing(GAP),
        )
        .direction(scrollable::Direction::Horizontal(rail))
        .height(Length::Fill)
        .into()
    }

    /// One button per entry of `bar`, in order, as the drawer and the strip both show them.
    fn button_items<'a>(&self, bar: &'a ButtonBar) -> Vec<Element<'a, Message>> {
        let gate = self.gate();
        bar.buttons
            .iter()
            .enumerate()
            .map(|(index, entry)| {
                let refusal = gate.check(&entry.action).err();
                let button = ButtonKind::Secondary
                    .compact(&entry.label)
                    .focus_on_click(false)
                    .on_press_maybe(refusal.is_none().then_some(Message::Pressed(index)));
                with_reason(
                    button,
                    refusal.map(strings::button_bars_refusal),
                    Position::Top,
                )
            })
            .collect()
    }

    /// The question a send waits on, as a popup: the values of the button's prompts, then, for a
    /// group send, the confirmation of how many sessions it reaches.
    fn question(&self) -> Option<Popup<'_, Message>> {
        let pending = self.pending.as_ref()?;
        let cancel = PopupButton::new(strings::BUTTON_BARS_CANCEL, Message::PromptCancelled).safe();
        Some(if pending.prompts.is_empty() {
            Popup::new(
                CONFIRM_POPUP,
                strings::BUTTON_BARS_CONFIRM_HEADING,
                Message::PromptCancelled,
            )
            .text(strings::button_bars_confirm_title(
                &pending.button,
                pending.send.plans.len(),
                pending.send.desktops(),
            ))
            .button(cancel)
            .button(PopupButton::new(
                strings::BUTTON_BARS_SEND,
                Message::Confirmed,
            ))
        } else {
            Popup::new(
                PROMPT_POPUP,
                strings::button_bars_prompt_title(&pending.button),
                Message::PromptCancelled,
            )
            .body(Self::prompt_fields(pending))
            .focus_on(Self::prompt_field_id(0))
            .button(cancel)
            .button(PopupButton::new(
                strings::BUTTON_BARS_SEND,
                Message::PromptSubmitted,
            ))
        })
    }

    fn prompt_fields(pending: &Pending) -> Element<'_, Message> {
        let mut fields = column![].spacing(GAP);
        for (index, (prompt, value)) in pending.prompts.iter().zip(&pending.values).enumerate() {
            fields = fields
                .push(text(prompt.label.as_str()).size(TEXT_SIZE))
                .push(
                    style::text_field(strings::PROMPT_ANSWER_PLACEHOLDER, value)
                        .id(Self::prompt_field_id(index))
                        .on_input(move |value| Message::PromptEdited(index, value))
                        .on_submit(Message::PromptSubmitted)
                        .size(TEXT_SIZE)
                        .padding(3.0),
                );
        }
        fields.into()
    }
}

/// A task that yields `plan` as [`Message::Resume`] after `delay`.
fn sleep(delay: Duration, plan: SendPlan) -> Task<Message> {
    Task::perform(
        async move {
            tokio::time::sleep(delay).await;
            plan
        },
        Message::Resume,
    )
}

impl PanelHost<crate::app::Message> for ButtonBarPanel {
    fn id(&self) -> PanelId {
        Self::panel_id()
    }

    fn title(&self) -> &str {
        strings::BUTTON_BARS_TITLE
    }

    fn icon(&self) -> &str {
        strings::BUTTON_BARS_ICON
    }

    fn slots(&self) -> &[Slot] {
        &[Slot::Bottom, Slot::Left]
    }

    fn view(&self) -> Element<'_, crate::app::Message> {
        self.content().map(crate::app::Message::ButtonBar)
    }

    fn header_actions(&self) -> Option<Element<'_, crate::app::Message>> {
        let shown = self.shown().is_some();
        let has_override = self
            .active
            .as_ref()
            .and_then(|active| active.session)
            .is_some_and(|session| self.assignments.has_override(session));
        let header = |label| ButtonKind::Header.compact(label);
        let controls = row![
            header(strings::BUTTON_BARS_USE_DEFAULT)
                .on_press_maybe(has_override.then_some(Message::UseDefault)),
            header(strings::BUTTON_BARS_EXPORT).on_press_maybe(shown.then_some(Message::Export)),
            header(strings::BUTTON_BARS_IMPORT)
                .id(IMPORT_ID)
                .on_press(Message::Import),
            header(strings::BUTTON_BARS_EDIT).on_press(Message::EditBars),
        ]
        .spacing(GAP)
        .align_y(Alignment::Center);
        Some(Element::from(controls).map(crate::app::Message::ButtonBar))
    }

    fn offers_close_on_action(&self) -> bool {
        true
    }

    fn quick_actions(&self) -> Option<Element<'_, crate::app::Message>> {
        let items = self.shown().map(|bar| self.button_items(bar));
        let controls = row![self.bar_select(None).padding([1.0, 4.0])]
            .extend(items.into_iter().flatten())
            .spacing(GAP)
            .align_y(Alignment::Center);
        Some(Element::from(controls).map(crate::app::Message::ButtonBar))
    }

    fn popup(&self) -> Option<Element<'_, crate::app::Message>> {
        self.question()
            .map(|popup| popup.map(crate::app::Message::ButtonBar).view())
    }

    fn visibility_changed(&mut self, visible: bool) -> Task<crate::app::Message> {
        self.visible = visible;
        Task::none()
    }

    fn focus_changed(&mut self, focused: bool) -> Task<crate::app::Message> {
        if focused {
            widget::operation::focus(self.focus_target())
        } else {
            Task::none()
        }
    }
}

#[cfg(test)]
mod tests;
