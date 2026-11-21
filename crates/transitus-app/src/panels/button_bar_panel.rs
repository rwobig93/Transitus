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
mod tests {
    use std::cell::RefCell;
    use std::collections::BTreeMap;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use transitus_core::button_bar::{HookArg, HookArgs, Piece, ScriptHookId};
    use transitus_core::model::Button;
    use transitus_core::storage::AtomicWriter;
    use transitus_script::api::VaultAccess;
    use transitus_vault::Vault;

    use super::*;

    const PASSWORD: &str = "s3cret-pass";
    const USERNAME: &str = "svc-backup";

    #[derive(Default)]
    struct Recorder {
        writes: RefCell<Vec<(TabId, Vec<u8>)>>,
        /// What VNC tabs were typed.
        typed: RefCell<Vec<(TabId, Vec<Piece<'static>>)>>,
        /// Why VNC tabs refuse to be typed into, when they do.
        refusal: Option<Refusal>,
        /// The sessions the sink knows besides whatever the test pushes.
        sessions: Vec<ActiveSession>,
        /// The script that holds a tab, as the user's sink reports it.
        held: RefCell<std::collections::HashMap<TabId, String>>,
    }

    impl Recorder {
        fn with_sessions(sessions: Vec<ActiveSession>) -> Self {
            Self {
                sessions,
                ..Self::default()
            }
        }

        fn written(&self) -> Vec<u8> {
            self.writes
                .borrow()
                .iter()
                .flat_map(|(_, bytes)| bytes.clone())
                .collect()
        }

        fn written_to(&self, tab: TabId) -> Vec<u8> {
            self.writes
                .borrow()
                .iter()
                .filter(|(to, _)| *to == tab)
                .flat_map(|(_, bytes)| bytes.clone())
                .collect()
        }
    }

    impl SendSink for Recorder {
        fn kind(&self, tab: TabId) -> Option<TabKind> {
            self.session(tab)
                .and_then(|session| session.focus.text_kind())
        }

        fn send(&self, tab: TabId, bytes: &[u8]) -> bool {
            self.writes.borrow_mut().push((tab, bytes.to_vec()));
            true
        }

        fn type_pieces(&self, tab: TabId, pieces: &[Piece<'_>]) -> Result<usize, Refusal> {
            if let Some(refusal) = self.refusal {
                return Err(refusal);
            }
            let owned = pieces.iter().cloned().map(Piece::into_owned).collect();
            self.typed.borrow_mut().push((tab, owned));
            Ok(0)
        }

        fn session(&self, tab: TabId) -> Option<ActiveSession> {
            self.sessions.iter().find(|s| s.tab == tab).cloned()
        }

        fn held_by(&self, tab: TabId) -> Option<String> {
            self.held.borrow().get(&tab).cloned()
        }
    }

    struct OneCredential(CredentialRef);

    impl SecretSource for OneCredential {
        fn password(&self, credential: CredentialRef) -> Result<Secret<String>, SecretError> {
            if credential == self.0 {
                Ok(Secret::new(PASSWORD.to_owned()))
            } else {
                Err(SecretError::NotFound)
            }
        }

        fn username(&self, credential: CredentialRef) -> Result<Secret<String>, SecretError> {
            if credential == self.0 {
                Ok(Secret::new(USERNAME.to_owned()))
            } else {
                Err(SecretError::NotFound)
            }
        }
    }

    /// One credential in a vault whose lock the test flips; reads fail with `Locked` meanwhile.
    struct LockableVault {
        credential: CredentialRef,
        locked: Arc<AtomicBool>,
    }

    impl LockableVault {
        fn read(
            &self,
            credential: CredentialRef,
            value: &str,
        ) -> Result<Secret<String>, SecretError> {
            if self.locked.load(Ordering::SeqCst) {
                Err(SecretError::Locked)
            } else if credential == self.credential {
                Ok(Secret::new(value.to_owned()))
            } else {
                Err(SecretError::NotFound)
            }
        }
    }

    impl SecretSource for LockableVault {
        fn password(&self, credential: CredentialRef) -> Result<Secret<String>, SecretError> {
            self.read(credential, PASSWORD)
        }

        fn username(&self, credential: CredentialRef) -> Result<Secret<String>, SecretError> {
            self.read(credential, USERNAME)
        }
    }

    /// Answers every request to unlock; `unlocks` says whether the answer also opens the vault.
    struct FakeAsk {
        locked: Arc<AtomicBool>,
        answer: bool,
        unlocks: bool,
        asked: Arc<AtomicUsize>,
    }

    impl UnlockAsk for FakeAsk {
        fn ask(&self) -> BoxFuture<'static, bool> {
            self.asked.fetch_add(1, Ordering::SeqCst);
            let (locked, answer, unlocks) = (Arc::clone(&self.locked), self.answer, self.unlocks);
            Box::pin(async move {
                if unlocks {
                    locked.store(false, Ordering::SeqCst);
                }
                answer
            })
        }
    }

    /// A locked vault with `credential`, and a panel that asks `answer` to unlock it.
    struct LockedRig {
        panel: ButtonBarPanel,
        locked: Arc<AtomicBool>,
        asked: Arc<AtomicUsize>,
        credential: CredentialRef,
        _dir: tempfile::TempDir,
    }

    impl LockedRig {
        fn new(button: &str, answer: bool, unlocks: bool) -> Self {
            let dir = tempfile::tempdir().expect("tempdir");
            let credential = CredentialRef::random();
            let text = button.replace("ID", &credential.0.to_string());
            let mut panel = panel_with(&dir, vec![bar("Login", &[("Login", send(&text))])]);
            let locked = Arc::new(AtomicBool::new(true));
            let asked = Arc::new(AtomicUsize::new(0));
            panel.secrets = Box::new(LockableVault {
                credential,
                locked: Arc::clone(&locked),
            });
            panel.unlock = Some(Arc::new(FakeAsk {
                locked: Arc::clone(&locked),
                answer,
                unlocks,
                asked: Arc::clone(&asked),
            }));
            panel.set_active(Some(active(None)));
            Self {
                panel,
                locked,
                asked,
                credential,
                _dir: dir,
            }
        }

        fn asks(&self) -> usize {
            self.asked.load(Ordering::SeqCst)
        }
    }

    /// The messages `task` yields without waiting for a timer.
    fn outputs(task: Task<Message>) -> Vec<Message> {
        use std::task::{Context, Poll, Waker};

        use iced::futures::StreamExt;

        let Some(mut stream) = iced_runtime::task::into_stream(task) else {
            return Vec::new();
        };
        let mut context = Context::from_waker(Waker::noop());
        let mut messages = Vec::new();
        // A task yields to the runtime once before it starts, so a few polls get past that;
        // one that is still waiting after them (a timer) yields nothing here.
        let mut idle = 0;
        loop {
            let next = std::pin::pin!(stream.next());
            match std::future::Future::poll(next, &mut context) {
                Poll::Ready(Some(iced_runtime::Action::Output(message))) => messages.push(message),
                Poll::Ready(Some(_)) => {}
                Poll::Ready(None) => return messages,
                Poll::Pending if idle < 8 => idle += 1,
                Poll::Pending => return messages,
            }
        }
    }

    fn send(text: &str) -> ButtonAction {
        ButtonAction::SendString(EscapedString::parse(text).expect("parses"))
    }

    fn bar(name: &str, buttons: &[(&str, ButtonAction)]) -> ButtonBar {
        ButtonBar {
            id: ButtonBarId::random(),
            name: name.into(),
            buttons: buttons
                .iter()
                .map(|(label, action)| Button {
                    label: (*label).into(),
                    action: action.clone(),
                    hook_args: Default::default(),
                    hook_ask: false,
                })
                .collect(),
            schema_version: ButtonBar::SCHEMA_VERSION,
        }
    }

    fn active(session: Option<SessionId>) -> ActiveSession {
        ActiveSession {
            tab: TabId::test(1),
            focus: FocusKind::Terminal,
            session,
            connected: true,
            context: SessionContext {
                session: "sw1".into(),
                host: Some("10.0.0.1".into()),
                port: Some(22),
                user: Some("admin".into()),
                now: DateTime::from_unix(0),
            },
        }
    }

    fn panel_with(dir: &tempfile::TempDir, bars: Vec<ButtonBar>) -> ButtonBarPanel {
        let mut panel = ButtonBarPanel::default();
        panel.open(dir.path(), dir.path(), VaultSlot::default());
        for bar in bars {
            panel.save_bar(&bar).expect("save bar");
            panel.bars.push(bar);
        }
        panel.sort_bars();
        panel
    }

    #[test]
    fn the_vault_source_reads_one_password_and_fails_closed_when_locked() {
        use transitus_vault::{MasterPasswordKek, VaultEntry};
        let dir = tempfile::tempdir().expect("tempdir");
        let kek =
            MasterPasswordKek::for_tests(Secret::new("correct horse".to_owned())).expect("kek");
        let mut vault = Vault::create(dir.path(), &kek).expect("create vault");
        let entry = VaultEntry::new(EntryKind::Password(Secret::new(PASSWORD.to_owned())))
            .with_username(USERNAME)
            .expect("username");
        let key = VaultEntry::new(EntryKind::KeyFileRef("id_rsa".into()));
        let (entry_id, key_id) = (entry.id, key.id);
        vault.put_entry(&entry).expect("put");
        vault.put_entry(&key).expect("put");
        let vault = Arc::new(Mutex::new(vault));
        let secrets = VaultSecrets::new(VaultSlot::filled(vault.clone()));

        let password = secrets.password(entry_id).expect("password");
        assert_eq!(password.expose_secret(), PASSWORD);
        let username = secrets.username(entry_id).expect("username");
        assert_eq!(username.expose_secret(), USERNAME);
        assert_eq!(
            secrets.password(CredentialRef::random()).err(),
            Some(SecretError::NotFound)
        );
        assert_eq!(
            secrets.username(CredentialRef::random()).err(),
            Some(SecretError::NotFound)
        );
        assert_eq!(
            secrets.password(key_id).err(),
            Some(SecretError::NoPassword)
        );
        assert_eq!(
            secrets.username(key_id).err(),
            Some(SecretError::NoUsername)
        );

        vault.lock().expect("lock").lock();
        assert_eq!(secrets.password(entry_id).err(), Some(SecretError::Locked));
        assert_eq!(secrets.username(entry_id).err(), Some(SecretError::Locked));
        assert_eq!(
            secrets.exists(entry_id),
            Some(true),
            "the file names are listed while locked"
        );
        assert_eq!(secrets.exists(CredentialRef::random()), Some(false));
        assert_eq!(
            VaultSecrets::default().password(entry_id).err(),
            Some(SecretError::Unavailable)
        );
        assert_eq!(VaultSecrets::default().exists(entry_id), None);
    }

    #[test]
    fn a_vault_user_reference_writes_the_username_and_keeps_it_out_of_the_notice() {
        let dir = tempfile::tempdir().expect("tempdir");
        let credential = CredentialRef::random();
        let login = bar(
            "Login",
            &[("User", send(&format!("{{vault-user:{}}}\\r", credential.0)))],
        );
        let mut panel = panel_with(&dir, vec![login]);
        panel.secrets = Box::new(OneCredential(credential));
        panel.set_active(Some(active(None)));
        let sink = Recorder::default();

        let _ = panel.update(Message::Pressed(0), &sink);

        assert_eq!(sink.written(), format!("{USERNAME}\r").into_bytes());
        assert_eq!(panel.notice, None);
    }

    #[test]
    fn a_vault_created_after_the_panel_opened_resolves_a_vault_reference() {
        use transitus_vault::{MasterPasswordKek, VaultEntry};
        let dir = tempfile::tempdir().expect("tempdir");
        let vault_dir = tempfile::tempdir().expect("tempdir");
        let kek =
            MasterPasswordKek::for_tests(Secret::new("correct horse".to_owned())).expect("kek");
        let mut vault = Vault::create(vault_dir.path(), &kek).expect("create vault");
        let entry = VaultEntry::new(EntryKind::Password(Secret::new(PASSWORD.to_owned())));
        vault.put_entry(&entry).expect("put");
        let login = bar(
            "Login",
            &[("Password", send(&format!("{{vault:{}}}\\r", entry.id.0)))],
        );
        let slot = VaultSlot::default();
        let mut panel = ButtonBarPanel::default();
        panel.open(dir.path(), dir.path(), slot.clone());
        panel.save_bar(&login).expect("save bar");
        panel.bars.push(login);
        let asked = Arc::new(AtomicUsize::new(0));
        panel.unlock = Some(Arc::new(FakeAsk {
            locked: Arc::default(),
            answer: true,
            unlocks: false,
            asked: Arc::clone(&asked),
        }));
        panel.set_active(Some(active(None)));

        let sink = Recorder::default();
        let _ = panel.update(Message::Pressed(0), &sink);
        assert!(sink.written().is_empty(), "no vault, nothing written");
        assert!(panel.notice.is_some(), "the press says why");
        assert_eq!(
            asked.load(Ordering::SeqCst),
            0,
            "no vault, no unlock dialog"
        );

        assert!(slot.fill(Arc::new(Mutex::new(vault))));
        panel.notice = None;
        let sink = Recorder::default();
        let _ = panel.update(Message::Pressed(0), &sink);

        assert_eq!(sink.written(), format!("{PASSWORD}\r").into_bytes());
        assert_eq!(panel.notice, None);
        assert_eq!(asked.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn a_locked_vault_asks_once_and_then_sends_the_same_string() {
        let mut rig = LockedRig::new("user{delay:10ms}{vault:ID}\\r", true, true);
        let sink = Recorder::default();
        let plan = SendPlan::new(
            &active(None),
            TabKind::Terminal,
            EscapedString::parse(&format!(
                "user{{delay:10ms}}{{vault:{}}}\\r",
                rig.credential.0
            ))
            .expect("parses"),
        );

        let _pause = rig.panel.run(plan.clone(), &sink);
        assert_eq!(
            sink.written(),
            b"user",
            "the text before the delay goes out"
        );
        let mut resume = plan;
        resume.next = 2;
        let asking = rig.panel.update(Message::Resume(resume), &sink);

        assert_eq!(rig.asks(), 1);
        assert_eq!(
            sink.written(),
            b"user",
            "nothing of the password before the answer"
        );
        assert_eq!(rig.panel.notice, None);
        let mut answers = outputs(asking);
        assert_eq!(answers.len(), 1);
        let Some(Message::VaultAnswered(plans, true)) = answers.pop() else {
            panic!("the answer is a VaultAnswered(.., true): {answers:?}");
        };
        assert_eq!(plans.len(), 1);
        assert_eq!(
            plans[0].next, 2,
            "resumes at the chunk that needed the vault"
        );
        assert!(!rig.locked.load(Ordering::SeqCst));

        let _ = rig.panel.update(Message::VaultAnswered(plans, true), &sink);

        assert_eq!(
            sink.written(),
            format!("user{PASSWORD}\r").into_bytes(),
            "the text before the failing chunk is not sent twice"
        );
        assert_eq!(rig.asks(), 1);
        assert_eq!(rig.panel.notice, None);
    }

    #[test]
    fn a_click_on_a_locked_vault_sends_nothing_until_it_is_unlocked() {
        let mut rig = LockedRig::new("a{vault:ID}", true, true);
        let sink = Recorder::default();

        let asking = rig.panel.update(Message::Pressed(0), &sink);

        assert_eq!(rig.asks(), 1);
        assert!(sink.written().is_empty());
        for answer in outputs(asking) {
            let _ = rig.panel.update(answer, &sink);
        }
        assert_eq!(sink.written(), format!("a{PASSWORD}").into_bytes());
    }

    #[test]
    fn a_vault_locked_again_after_the_unlock_fails_without_asking_a_second_time() {
        // The user answers yes, but the vault is locked again by the time the string resolves.
        let mut rig = LockedRig::new("{vault:ID}\\r", true, false);
        let sink = Recorder::default();

        let asking = rig.panel.update(Message::Pressed(0), &sink);
        for answer in outputs(asking) {
            let again = rig.panel.update(answer, &sink);
            assert!(outputs(again).is_empty(), "no second request");
        }

        assert_eq!(rig.asks(), 1);
        assert!(sink.written().is_empty());
        assert_eq!(
            rig.panel.notice.as_deref(),
            Some(strings::BUTTON_BARS_VAULT_LOCKED)
        );
    }

    #[test]
    fn a_skipped_unlock_writes_nothing_and_says_the_vault_is_locked() {
        let mut rig = LockedRig::new("{vault:ID}\\r", false, false);
        let sink = Recorder::default();

        let asking = rig.panel.update(Message::Pressed(0), &sink);
        let answers = outputs(asking);
        assert!(matches!(
            &answers[..],
            [Message::VaultAnswered(plans, false)] if plans.len() == 1
        ));
        for answer in answers {
            let _ = rig.panel.update(answer, &sink);
        }

        assert!(sink.written().is_empty());
        assert_eq!(
            rig.panel.notice.as_deref(),
            Some(strings::BUTTON_BARS_VAULT_LOCKED)
        );
        assert_eq!(rig.asks(), 1);
    }

    #[test]
    fn without_a_way_to_ask_a_locked_vault_keeps_the_plain_notice() {
        let mut rig = LockedRig::new("{vault:ID}\\r", true, true);
        rig.panel.unlock = None;
        let sink = Recorder::default();

        let task = rig.panel.update(Message::Pressed(0), &sink);

        assert!(outputs(task).is_empty());
        assert_eq!(rig.asks(), 0);
        assert!(sink.written().is_empty());
        assert_eq!(
            rig.panel.notice.as_deref(),
            Some("The vault is locked or not available")
        );
    }

    #[test]
    fn a_group_send_to_several_locked_sessions_asks_exactly_once() {
        let mut rig = LockedRig::new("{vault:ID}\\r", true, true);
        let dir = tempfile::tempdir().expect("tempdir");
        set_threshold(&dir, 10);
        let ids = [SessionId::random(), SessionId::random()];
        let members = [
            member(1, "sw1", ids[0], true),
            member(2, "sw2", ids[1], true),
        ];
        let login = rig.panel.bars.clone();
        let mut group = group_panel(&dir, login, &members, &ids);
        group.secrets =
            std::mem::replace(&mut rig.panel.secrets, Box::new(VaultSecrets::default()));
        group.unlock = rig.panel.unlock.take();
        let sink = Recorder::with_sessions(members.to_vec());

        let asking = group.update(Message::Pressed(0), &sink);

        assert_eq!(rig.asks(), 1, "one request for both sessions");
        assert!(sink.written().is_empty());
        let answers = outputs(asking);
        assert!(matches!(
            &answers[..],
            [Message::VaultAnswered(plans, true)] if plans.len() == 2
        ));
        for answer in answers {
            let _ = group.update(answer, &sink);
        }
        let expected = format!("{PASSWORD}\r").into_bytes();
        assert_eq!(sink.written_to(TabId::test(1)), expected);
        assert_eq!(sink.written_to(TabId::test(2)), expected);
        assert_eq!(rig.asks(), 1);
    }

    #[test]
    fn invoke_never_opens_the_unlock_dialog() {
        let mut rig = LockedRig::new("{vault:ID}\\r", true, true);
        let bar = rig.panel.bars[0].id;
        let tab = active(None);
        let sink = Recorder::with_sessions(vec![tab.clone()]);

        let grant = VaultAccess::only([rig.credential]);
        let result = rig.panel.invoke(tab.tab, bar, 0, None, &grant, &sink);

        assert_eq!(
            result.err(),
            Some(InvokeError::Failed(
                strings::BUTTON_BARS_VAULT_LOCKED.to_owned()
            ))
        );
        assert_eq!(rig.asks(), 0);
        assert!(sink.written().is_empty());
    }

    /// An API caller whose grant lacks a credential the button types gets nothing typed and the
    /// vault is not read, whichever token names it; the granted caller gets the password.
    #[test]
    fn invoke_types_a_vault_entry_only_for_a_caller_granted_it() {
        for text in ["echo {vault:ID}\\r", "{vault-user:ID}"] {
            let mut rig = LockedRig::new(text, true, true);
            rig.locked.store(false, Ordering::SeqCst);
            let bar = rig.panel.bars[0].id;
            let tab = active(None);
            let sink = Recorder::with_sessions(vec![tab.clone()]);

            for denied in [
                VaultAccess::none(),
                VaultAccess::only([CredentialRef::random()]),
            ] {
                let result = rig.panel.invoke(tab.tab, bar, 0, None, &denied, &sink);

                assert_eq!(result.err(), Some(InvokeError::VaultDenied), "{text}");
            }
            assert!(sink.written().is_empty(), "{text}");
            assert_eq!(rig.asks(), 0);
        }

        let mut rig = LockedRig::new("echo {vault:ID}\\r", true, true);
        rig.locked.store(false, Ordering::SeqCst);
        let bar = rig.panel.bars[0].id;
        let tab = active(None);
        let sink = Recorder::with_sessions(vec![tab.clone()]);
        let granted = VaultAccess::only([CredentialRef::random(), rig.credential]);

        let _ = rig
            .panel
            .invoke(tab.tab, bar, 0, None, &granted, &sink)
            .expect("granted");

        assert_eq!(sink.written(), format!("echo {PASSWORD}\r").into_bytes());
    }

    #[test]
    fn invoke_types_a_button_without_vault_tokens_for_a_caller_without_a_grant() {
        assert_eq!(invoke_text("uptime\\r", None), Ok(b"uptime\r".to_vec()));
    }

    #[test]
    fn the_unlock_message_prints_no_prompt_answers() {
        let mut plan = SendPlan::new(
            &active(None),
            TabKind::Terminal,
            EscapedString::parse("{prompt:Pw}").expect("parses"),
        );
        plan.answers.set("Pw", "hunter2");
        let printed = format!("{:?}", Message::VaultAnswered(vec![plan], true));
        assert!(!printed.contains("hunter2"), "{printed}");
    }

    #[test]
    fn importing_a_bar_names_the_credentials_this_vault_lacks() {
        struct Holding(CredentialRef);
        impl SecretSource for Holding {
            fn password(&self, _: CredentialRef) -> Result<Secret<String>, SecretError> {
                Err(SecretError::Locked)
            }

            fn username(&self, _: CredentialRef) -> Result<Secret<String>, SecretError> {
                Err(SecretError::Locked)
            }

            fn exists(&self, credential: CredentialRef) -> Option<bool> {
                Some(credential == self.0)
            }
        }

        let (held, absent, also_absent) = (
            CredentialRef::random(),
            CredentialRef::random(),
            CredentialRef::random(),
        );
        let text = |bars: Vec<ButtonBar>| {
            let source_dir = tempfile::tempdir().expect("tempdir");
            let panel = panel_with(&source_dir, bars);
            BarExport::from_bars(panel.bars.iter())
                .to_toml()
                .expect("export")
        };
        let import = |text: String| {
            let dir = tempfile::tempdir().expect("tempdir");
            let mut panel = panel_with(&dir, Vec::new());
            panel.secrets = Box::new(Holding(held));
            let _ = panel.update(Message::ClipboardRead(Some(text)), &Recorder::default());
            panel.notice.expect("a notice")
        };

        let only_held = text(vec![bar(
            "Held",
            &[("Pw", send(&format!("{{vault:{}}}", held.0)))],
        )]);
        assert_eq!(import(only_held), "Imported 1 button bar");

        let two_missing = text(vec![bar(
            "Gone",
            &[
                (
                    "Pw",
                    send(&format!("{{vault:{0}}}{{vault-user:{0}}}", absent.0)),
                ),
                ("User", send(&format!("{{vault-user:{}}}", also_absent.0))),
                ("Held", send(&format!("{{vault:{}}}", held.0))),
            ],
        )]);
        let notice = import(two_missing);
        assert_eq!(
            notice,
            format!(
                "Imported 1 button bar; {}",
                strings::button_bars_imported_missing(2)
            )
        );
        assert!(notice.contains("2 credentials"), "{notice}");
    }

    #[test]
    fn a_click_writes_the_resolved_string_to_the_active_session() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ping = bar("Diag", &[("Ping", send("ping {host}\\r{key:ctrl-c}"))]);
        let mut panel = panel_with(&dir, vec![ping]);
        panel.set_active(Some(active(None)));
        let sink = Recorder::default();

        let _ = panel.update(Message::Pressed(0), &sink);

        assert_eq!(sink.written(), b"ping 10.0.0.1\r\x03");
        assert_eq!(panel.notice, None);
    }

    #[test]
    fn a_vault_reference_is_written_to_the_transport_but_not_shown_anywhere_else() {
        let dir = tempfile::tempdir().expect("tempdir");
        let credential = CredentialRef::random();
        let login = bar(
            "Login",
            &[("Password", send(&format!("{{vault:{}}}\\r", credential.0)))],
        );
        let mut panel = panel_with(&dir, vec![login]);
        panel.secrets = Box::new(OneCredential(credential));
        panel.set_active(Some(active(None)));
        let sink = Recorder::default();

        let _ = panel.update(Message::Pressed(0), &sink);

        assert_eq!(sink.written(), format!("{PASSWORD}\r").into_bytes());
        // The strings the panel keeps or would log carry no secret.
        assert_eq!(panel.notice, None);
        let stored = std::fs::read_dir(dir.path().join("button-bars"))
            .expect("bar dir")
            .map(|entry| entry.expect("entry").path())
            .filter(|path| path.extension().is_some_and(|ext| ext == "toml"))
            .map(|path| std::fs::read_to_string(path).expect("read"))
            .collect::<String>();
        assert!(
            stored.contains(&credential.0.to_string()),
            "the reference is stored"
        );
        assert!(!stored.contains(PASSWORD));
    }

    #[test]
    fn a_click_without_a_connected_session_sends_nothing_and_says_why() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut panel = panel_with(&dir, vec![bar("Diag", &[("Ping", send("ping"))])]);
        let sink = Recorder::default();

        let _ = panel.update(Message::Pressed(0), &sink);

        assert!(sink.written().is_empty());
        assert_eq!(
            panel.notice.as_deref(),
            Some(strings::button_bars_refusal(Reason::NoTab))
        );
    }

    #[test]
    fn a_delay_splits_the_send_and_the_rest_is_resolved_only_when_resumed() {
        let dir = tempfile::tempdir().expect("tempdir");
        let credential = CredentialRef::random();
        let seq = bar(
            "Seq",
            &[(
                "Seq",
                send(&format!("a{{delay:1s}}{{vault:{}}}", credential.0)),
            )],
        );
        let mut panel = panel_with(&dir, vec![seq]);
        panel.secrets = Box::new(OneCredential(credential));
        panel.set_active(Some(active(None)));
        let sink = Recorder::default();
        let mut context = active(None).context;
        context.now = DateTime::from_unix(0);
        let plan = SendPlan {
            tab: active(None).tab,
            kind: TabKind::Terminal,
            context,
            answers: PromptAnswers::default(),
            text: EscapedString::parse(&format!("a{{delay:1s}}{{vault:{}}}", credential.0))
                .expect("parses"),
            next: 0,
            asked_unlock: false,
            reader: Reader::Attended,
            links: None,
        };

        let _pause = panel.run(plan.clone(), &sink);
        assert_eq!(
            sink.written(),
            b"a",
            "only the part before the delay is written"
        );

        let mut resume = plan;
        resume.next = 2;
        let _ = panel.run(resume, &sink);
        assert_eq!(sink.written(), format!("a{PASSWORD}").into_bytes());
    }

    /// `plan` as the [`Message::Resume`] after the delay before chunk `next` carries it.
    fn resumed(plan: &SendPlan, next: usize) -> Message {
        Message::Resume(SendPlan {
            next,
            ..plan.clone()
        })
    }

    #[test]
    fn a_press_on_a_tab_a_script_holds_sends_nothing_and_says_why() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut panel = panel_with(&dir, vec![bar("Net", &[("Up", send("up"))])]);
        panel.set_active(Some(active(None)));
        let sink = Recorder::with_sessions(vec![active(None)]);
        sink.held
            .borrow_mut()
            .insert(TabId::test(1), "wait.lua".into());

        let _ = panel.update(Message::Pressed(0), &sink);

        assert!(sink.written().is_empty());
        assert_eq!(
            panel.notice(),
            Some(strings::scripts_tab_busy("wait.lua").as_str())
        );

        sink.held.borrow_mut().clear();
        let _ = panel.update(Message::Pressed(0), &sink);
        assert_eq!(sink.written(), b"up", "released: the press goes through");
    }

    #[test]
    fn a_delayed_chunk_stops_at_a_tab_that_became_held() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (first, _) = two_delayed_plans();
        let mut panel = panel_with(&dir, Vec::new());
        let sink = Recorder::default();
        let _ = panel.run(first.clone(), &sink);
        assert_eq!(sink.written(), b"a");

        sink.held
            .borrow_mut()
            .insert(TabId::test(1), "wait.lua".into());
        let _ = panel.update(resumed(&first, 2), &sink);

        assert_eq!(sink.written(), b"a", "the rest is not written");
        assert_eq!(
            panel.notice(),
            Some(strings::scripts_tab_busy("wait.lua").as_str())
        );
    }

    /// Two strings of two buttons on one tab: the first waits twice, the second once.
    fn two_delayed_plans() -> (SendPlan, SendPlan) {
        let plan = |text| {
            SendPlan::new(
                &active(None),
                TabKind::Terminal,
                EscapedString::parse(text).expect("parses"),
            )
        };
        (plan("a{delay:10ms}b{delay:10ms}c"), plan("x{delay:10ms}y"))
    }

    #[test]
    fn a_delay_that_ends_under_a_modal_writes_only_after_it_closes_and_in_order() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (first, second) = two_delayed_plans();

        // Without a modal: each resume writes at once.
        let mut panel = panel_with(&dir, Vec::new());
        let straight = Recorder::default();
        let _ = panel.run(first.clone(), &straight);
        let _ = panel.run(second.clone(), &straight);
        let _ = panel.update(resumed(&first, 2), &straight);
        let _ = panel.update(resumed(&second, 2), &straight);
        let _ = panel.update(resumed(&first, 4), &straight);
        assert_eq!(straight.written(), b"axbyc");

        let mut panel = panel_with(&dir, Vec::new());
        let sink = Recorder::default();
        let _ = panel.run(first.clone(), &sink);
        let _ = panel.run(second.clone(), &sink);
        assert_eq!(sink.written(), b"ax");

        let opened = panel.update(Message::ModalChanged(true), &sink);
        assert_eq!(opened.units(), 0);
        for resume in [resumed(&first, 2), resumed(&second, 2)] {
            assert_eq!(panel.update(resume, &sink).units(), 0, "no further timer");
        }
        assert_eq!(sink.written(), b"ax", "nothing is written behind the modal");
        assert_eq!(panel.modal.held(), 2);
        let _ = panel.update(Message::Reload, &sink);
        assert_eq!(panel.modal.held(), 2, "a reload keeps the held sends");

        let released = panel.update(Message::ModalChanged(false), &sink);
        assert_eq!(sink.written(), b"axby", "in the order the delays ended");
        assert_eq!(
            released.units(),
            1,
            "the first string waits for its second delay on the timer again"
        );
        assert_eq!(panel.modal.held(), 0);
        let _ = panel.update(Message::ModalChanged(false), &sink);
        assert_eq!(sink.written(), b"axby", "nothing is released twice");

        let _ = panel.update(resumed(&first, 4), &sink);
        assert_eq!(
            sink.written(),
            straight.written(),
            "the bytes of a run with no modal"
        );
        assert_eq!(panel.notice, None);
    }

    /// A sink whose tabs have all closed.
    struct NoTabs;

    impl SendSink for NoTabs {
        fn kind(&self, _tab: TabId) -> Option<TabKind> {
            None
        }

        fn send(&self, _tab: TabId, _bytes: &[u8]) -> bool {
            false
        }

        fn type_pieces(&self, _tab: TabId, _pieces: &[Piece<'_>]) -> Result<usize, Refusal> {
            Err(Refusal::NotConnected)
        }

        fn session(&self, _tab: TabId) -> Option<ActiveSession> {
            None
        }
    }

    #[test]
    fn the_panel_names_the_tab_it_sends_to_unless_a_group_decides_or_there_is_none() {
        use crate::credential_origin::probe::texts;

        let dir = tempfile::tempdir().expect("tempdir");
        let line = strings::button_bars_target("lab router");
        let shows = |panel: &ButtonBarPanel| texts(panel.content()).contains(&line);

        let mut panel = panel_with(&dir, vec![bar("Net", &[("Up", send("up"))])]);
        assert!(!shows(&panel), "no target: nothing extra");
        panel.set_active(Some(active(None)));
        panel.set_target_title(Some("lab router".into()));
        assert!(shows(&panel));
        panel.set_target_title(Some("lab switch".into()));
        assert!(!shows(&panel), "the line follows the pushed title");

        let ids = [SessionId::random(), SessionId::random()];
        let members = [
            member(1, "sw1", ids[0], true),
            member(2, "sw2", ids[1], true),
        ];
        let mut grouped = group_panel(&dir, Vec::new(), &members, &ids);
        grouped.set_target_title(Some("lab router".into()));
        assert!(!shows(&grouped), "a group send decides the targets");
    }

    #[test]
    fn a_click_confirmed_in_the_panels_popup_writes_after_the_sends_held_behind_it() {
        let dir = tempfile::tempdir().expect("tempdir");
        set_threshold(&dir, 1);
        let ids = [SessionId::random(), SessionId::random()];
        let members = [
            member(1, "sw1", ids[0], true),
            member(2, "sw2", ids[1], true),
        ];
        let mut panel = group_panel(
            &dir,
            vec![bar("Diag", &[("Go", send("go"))])],
            &members,
            &ids,
        );
        let sink = Recorder::with_sessions(members.to_vec());
        let (first, second) = two_delayed_plans();
        let _ = panel.run(first.clone(), &sink);
        let _ = panel.run(second.clone(), &sink);
        let _ = panel.update(Message::ModalChanged(true), &sink);
        for resume in [resumed(&first, 2), resumed(&second, 2)] {
            let _ = panel.update(resume, &sink);
        }
        assert_eq!(panel.modal.held(), 2);
        assert_eq!(sink.written_to(TabId::test(1)), b"ax");

        let _ = panel.update(Message::Pressed(0), &sink);
        assert!(panel.pending.is_some(), "the click asks first");
        let _ = panel.update(Message::Confirmed, &sink);

        assert_eq!(
            sink.written_to(TabId::test(1)),
            b"axbygo",
            "the held chunks go before the confirmed click"
        );
        assert_eq!(sink.written_to(TabId::test(2)), b"go");
        assert_eq!(panel.modal.held(), 0);
        let _ = panel.update(Message::ModalChanged(false), &sink);
        assert_eq!(
            sink.written_to(TabId::test(1)),
            b"axbygo",
            "closing the modal releases nothing twice"
        );
    }

    #[test]
    fn a_held_send_whose_tab_closed_fails_like_any_resumed_send() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (first, _) = two_delayed_plans();
        let mut panel = panel_with(&dir, Vec::new());
        let _ = panel.update(resumed(&first, 2), &NoTabs);
        let unheld = panel.notice.take();
        assert_eq!(unheld.as_deref(), Some(strings::BUTTON_BARS_SEND_FAILED));

        let _ = panel.update(Message::ModalChanged(true), &NoTabs);
        let _ = panel.update(resumed(&first, 2), &NoTabs);
        assert_eq!(panel.notice, None, "held, not tried yet");
        let released = panel.update(Message::ModalChanged(false), &NoTabs);

        assert_eq!(panel.notice, unheld);
        assert_eq!(released.units(), 0, "dropped: no timer for the rest");
        assert_eq!(panel.modal.held(), 0);
    }

    #[test]
    fn prompts_are_asked_once_and_the_answer_is_sent() {
        let dir = tempfile::tempdir().expect("tempdir");
        let vlan = bar(
            "Net",
            &[("VLAN", send("vlan {prompt:Id|10} {prompt:Id|20}\\r"))],
        );
        let mut panel = panel_with(&dir, vec![vlan]);
        panel.set_active(Some(active(None)));
        let sink = Recorder::default();

        let _ = panel.update(Message::Pressed(0), &sink);
        assert!(
            sink.written().is_empty(),
            "nothing is sent before the answer"
        );
        let pending = panel.pending.as_ref().expect("asks");
        assert_eq!(pending.prompts.len(), 1, "one prompt per label");
        assert_eq!(
            pending
                .values
                .iter()
                .map(|value| value.as_str())
                .collect::<Vec<_>>(),
            ["10"]
        );

        let _ = panel.update(Message::PromptEdited(0, "42".into()), &sink);
        let _ = panel.update(Message::PromptSubmitted, &sink);

        assert_eq!(sink.written(), b"vlan 42 42\r");
        assert!(panel.pending.is_none());
    }

    /// The typed values are held in wiping types and never printed.
    #[test]
    fn typed_prompt_values_are_zeroizing_and_never_show_up_in_debug_output() {
        fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>(_: &[T]) {}
        let printed = format!("{:?}", Message::PromptEdited(0, "hunter2".into()));
        assert!(!printed.contains("hunter2"), "{printed}");

        let dir = tempfile::tempdir().expect("tempdir");
        let mut panel = panel_with(&dir, vec![bar("Net", &[("V", send("{prompt:Id}"))])]);
        panel.set_active(Some(active(None)));
        let sink = Recorder::default();
        let _ = panel.update(Message::Pressed(0), &sink);
        let _ = panel.update(Message::PromptEdited(0, "hunter2".into()), &sink);
        let pending = panel.pending.as_ref().expect("asks");
        assert_zeroize_on_drop(&pending.values);
        assert_eq!(pending.values[0].as_str(), "hunter2");
    }

    #[test]
    fn cancelling_a_prompt_sends_nothing() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut panel = panel_with(&dir, vec![bar("Net", &[("V", send("{prompt:Id}"))])]);
        panel.set_active(Some(active(None)));
        let sink = Recorder::default();

        let _ = panel.update(Message::Pressed(0), &sink);
        let _ = panel.update(Message::PromptCancelled, &sink);

        assert!(sink.written().is_empty());
        assert!(panel.pending.is_none());
    }

    /// The bounds of every focusable control, in tree order.
    #[derive(Default)]
    struct Bounds(Vec<iced::Rectangle>);

    impl iced::advanced::widget::Operation for Bounds {
        fn focusable(
            &mut self,
            _: Option<&widget::Id>,
            bounds: iced::Rectangle,
            _: &mut dyn iced::advanced::widget::operation::Focusable,
        ) {
            self.0.push(bounds);
        }

        fn traverse(
            &mut self,
            operate: &mut dyn FnMut(&mut dyn iced::advanced::widget::Operation),
        ) {
            operate(self);
        }
    }

    fn bounds_of(view: Element<'_, Message>, size: iced::Size) -> Vec<iced::Rectangle> {
        let mut probe = crate::panels::focus_probe::Probe::sized(view, size);
        let mut bounds = Bounds::default();
        probe.operate(&mut bounds);
        bounds.0
    }

    /// What Enter presses on each enabled control of `view`, as debug text.
    fn presses<M: std::fmt::Debug + 'static>(view: Element<'_, M>) -> Vec<String> {
        crate::panels::focus_probe::Probe::new(view)
            .activate_each(iced::keyboard::key::Named::Enter)
            .into_iter()
            .map(|messages| {
                let named: Vec<String> = messages.iter().map(|m| format!("{m:?}")).collect();
                named.join(", ")
            })
            .collect()
    }

    #[test]
    fn a_clicked_bar_button_sends_once_and_space_does_not_send_it_again() {
        use crate::panels::focus_probe::Probe;
        use iced::keyboard::key::Named;
        use iced::mouse;

        let dir = tempfile::tempdir().expect("tempdir");
        let bar = bar("Net", &[("Go", send("go"))]);
        let mut panel = panel_with(&dir, Vec::new());
        panel.set_active(Some(active(None)));
        let mut probe = Probe::new(iced::widget::row(panel.button_items(&bar)).into());

        let click = [
            iced::Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left)),
            iced::Event::Mouse(mouse::Event::ButtonReleased(mouse::Button::Left)),
        ];
        let clicked = probe.send_at(&click, iced::Point::new(8.0, 8.0));
        assert_eq!(format!("{clicked:?}"), "[Pressed(0)]");
        assert_eq!(probe.focused(), None, "a click leaves no focus ring");
        assert!(
            probe.tap(Named::Space).is_empty(),
            "Space does not repeat it"
        );

        // Tab then Space still sends.
        probe.apply(iced::widget::operation::focus_next::<()>());
        assert_eq!(format!("{:?}", probe.tap(Named::Space)), "[Pressed(0)]");
    }

    #[test]
    fn the_header_holds_the_bar_wide_actions_and_the_body_the_actions_of_the_shown_bar() {
        use crate::credential_origin::probe::texts;

        let dir = tempfile::tempdir().expect("tempdir");
        let lab = bar("Lab", &[("Go", send("go"))]);
        let lab_id = lab.id;
        let mut panel = panel_with(&dir, vec![lab]);
        panel.set_active(Some(active(None)));

        let header = PanelHost::header_actions(&panel).expect("header controls");
        assert_eq!(
            texts(header),
            [
                strings::BUTTON_BARS_USE_DEFAULT,
                strings::BUTTON_BARS_EXPORT,
                strings::BUTTON_BARS_IMPORT,
                strings::BUTTON_BARS_EDIT
            ]
        );
        let body = texts(PanelHost::view(&panel));
        for label in [
            strings::BUTTON_BARS_MAKE_DEFAULT,
            strings::BUTTON_BARS_EDIT_BAR,
        ] {
            assert!(body.contains(&label.to_owned()), "{label}: {body:?}");
        }
        for label in [
            strings::BUTTON_BARS_USE_DEFAULT,
            strings::BUTTON_BARS_EXPORT,
            strings::BUTTON_BARS_IMPORT,
            strings::BUTTON_BARS_EDIT,
        ] {
            assert!(
                !body.contains(&label.to_owned()),
                "{label} is in the header"
            );
        }

        // Use default waits for a per-session choice; the rest act on the shown bar.
        let header = presses(PanelHost::header_actions(&panel).expect("header controls"));
        assert_eq!(
            header,
            [
                "ButtonBar(Export)",
                "ButtonBar(Import)",
                "ButtonBar(EditBars)"
            ]
        );
        let body = presses(panel.content());
        assert!(body.contains(&"MakeDefault".to_owned()), "{body:?}");
        assert!(body.contains(&format!("EditBar({lab_id:?})")), "{body:?}");

        let session = SessionId::random();
        panel.set_active(Some(active(Some(session))));
        panel.assignments.set_override(session, lab_id);
        let header = presses(PanelHost::header_actions(&panel).expect("header controls"));
        assert_eq!(header[0], "ButtonBar(UseDefault)");
    }

    #[test]
    fn without_a_bar_only_import_and_edit_bars_are_available() {
        let dir = tempfile::tempdir().expect("tempdir");
        let panel = panel_with(&dir, Vec::new());

        let header = presses(PanelHost::header_actions(&panel).expect("header controls"));
        assert_eq!(header, ["ButtonBar(Import)", "ButtonBar(EditBars)"]);
        let body = presses(panel.content());
        assert!(
            !body
                .iter()
                .any(|p| p.contains("MakeDefault") || p.contains("EditBar(")),
            "{body:?}"
        );
    }

    #[test]
    fn the_bar_select_make_default_and_edit_bar_share_the_first_line() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut panel = panel_with(&dir, vec![bar("Lab", &[("Go", send("go"))])]);
        panel.set_active(Some(active(None)));

        let bounds = bounds_of(panel.content(), iced::Size::new(600.0, 300.0));

        let [select, make_default, edit_bar, ..] = bounds[..] else {
            panic!("select, Make default, Edit bar and the bar's buttons: {bounds:?}");
        };
        let middle = |b: iced::Rectangle| b.y + b.height / 2.0;
        assert!((middle(select) - middle(make_default)).abs() < 0.5);
        assert!((middle(make_default) - middle(edit_bar)).abs() < 0.5);
        assert!(select.x < make_default.x && make_default.x < edit_bar.x);
        assert!(
            edit_bar.x + edit_bar.width > 590.0 - 8.0,
            "the buttons sit at the end of the line"
        );
    }

    #[test]
    fn the_buttons_run_down_and_continue_in_columns_to_the_right() {
        let dir = tempfile::tempdir().expect("tempdir");
        let many: Vec<(String, ButtonAction)> =
            (0..40).map(|n| (format!("B{n}"), send("x"))).collect();
        let refs: Vec<(&str, ButtonAction)> = many
            .iter()
            .map(|(label, action)| (label.as_str(), action.clone()))
            .collect();
        let mut panel = panel_with(&dir, vec![bar("Lab", &refs), bar("Few", &refs[..3])]);
        panel.set_active(Some(active(None)));
        let size = iced::Size::new(500.0, 200.0);
        let pick = |panel: &mut ButtonBarPanel, name: &str| {
            let id = panel
                .bars
                .iter()
                .find(|bar| bar.name == name)
                .map(|bar| bar.id)
                .expect("bar");
            let choice = BarChoice {
                id,
                name: name.into(),
            };
            let _ = panel.update(Message::BarPicked(choice), &Recorder::default());
        };
        pick(&mut panel, "Lab");
        let buttons = |panel: &ButtonBarPanel, count: usize| {
            let bounds = bounds_of(panel.content(), size);
            bounds[bounds.len() - count..].to_vec()
        };

        let columns = buttons(&panel, 40);
        let mut xs: Vec<f32> = columns.iter().map(|b| b.x).collect();
        xs.dedup_by(|a, b| (*a - *b).abs() < 0.5);
        assert!(xs.len() > 1, "more than one column: {xs:?}");
        assert!(xs.windows(2).all(|pair| pair[0] < pair[1]), "left to right");
        assert!(
            columns.iter().all(|b| b.y + b.height <= size.height),
            "no button crosses the drawer's bottom"
        );
        assert!(columns[1].y > columns[0].y, "the first column runs down");

        pick(&mut panel, "Few");
        let few = buttons(&panel, 3);
        assert!(
            few.iter().all(|b| (b.x - few[0].x).abs() < 0.5),
            "one column"
        );
    }

    #[test]
    fn a_plain_press_is_an_attempt() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut panel = panel_with(&dir, vec![bar("Net", &[("Go", send("go"))])]);
        panel.set_active(Some(active(None)));
        let sink = Recorder::default();
        assert!(!panel.take_acted(), "nothing pressed yet");

        let _ = panel.update(Message::Pressed(0), &sink);
        assert!(panel.take_acted());
        assert!(!panel.take_acted(), "asking clears it");

        let _ = panel.update(Message::Tick, &sink);
        assert!(!panel.take_acted(), "other messages are not attempts");
    }

    #[test]
    fn a_press_with_no_session_to_send_to_is_not_an_attempt() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut panel = panel_with(&dir, vec![bar("Net", &[("Go", send("go"))])]);
        let sink = Recorder::default();

        let _ = panel.update(Message::Pressed(0), &sink);

        assert!(!panel.take_acted());
        assert_eq!(
            panel.notice.as_deref(),
            Some(strings::button_bars_refusal(Reason::NoTab))
        );
    }

    #[test]
    fn a_prompt_is_an_attempt_only_once_it_is_submitted() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut panel = panel_with(&dir, vec![bar("Net", &[("V", send("{prompt:Id}"))])]);
        panel.set_active(Some(active(None)));
        let sink = Recorder::default();

        let _ = panel.update(Message::Pressed(0), &sink);
        assert!(!panel.take_acted(), "the question is open");
        let _ = panel.update(Message::PromptCancelled, &sink);
        assert!(!panel.take_acted(), "cancelled");

        let _ = panel.update(Message::Pressed(0), &sink);
        let _ = panel.update(Message::PromptSubmitted, &sink);
        assert!(panel.take_acted());
    }

    #[test]
    fn a_group_send_is_an_attempt_only_once_it_is_confirmed() {
        let dir = tempfile::tempdir().expect("tempdir");
        set_threshold(&dir, 1);
        let ids = [SessionId::random(), SessionId::random()];
        let members = [
            member(1, "sw1", ids[0], true),
            member(2, "sw2", ids[1], true),
        ];
        let mut panel = group_panel(
            &dir,
            vec![bar("Diag", &[("Go", send("go"))])],
            &members,
            &ids,
        );
        let sink = Recorder::with_sessions(members.to_vec());

        let _ = panel.update(Message::Pressed(0), &sink);
        assert!(panel.pending.is_some() && !panel.take_acted(), "asks first");
        let _ = panel.update(Message::PromptCancelled, &sink);
        assert!(!panel.take_acted(), "declined");

        let _ = panel.update(Message::Pressed(0), &sink);
        let _ = panel.update(Message::Confirmed, &sink);
        assert!(panel.take_acted());
    }

    #[test]
    fn a_vault_locked_send_and_a_script_hook_are_attempts() {
        let mut rig = LockedRig::new("a{vault:ID}", false, false);
        let sink = Recorder::default();
        let _ = rig.panel.update(Message::Pressed(0), &sink);
        assert!(rig.panel.take_acted(), "asking to unlock is an attempt");

        let dir = tempfile::tempdir().expect("tempdir");
        let hook = ButtonAction::RunScriptHook(ScriptHookId("backup".into()));
        let mut panel = panel_with(&dir, vec![bar("Ops", &[("Backup", hook)])]);
        let _ = panel.update(Message::Pressed(0), &sink);
        assert!(panel.take_acted(), "a hook the engine refused");
        panel.set_hooks(Box::new(RecordingHooks::default()));
        let _ = panel.update(Message::Pressed(0), &sink);
        assert!(panel.take_acted(), "a hook that ran");
    }

    #[test]
    fn invoke_is_not_a_click() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ops = bar("Ops", &[("Go", send("go"))]);
        let ops_id = ops.id;
        let mut panel = panel_with(&dir, vec![ops]);
        let sink = Recorder::with_sessions(vec![active(None)]);

        let _ = panel
            .invoke(TabId::test(1), ops_id, 0, None, &VaultAccess::none(), &sink)
            .expect("invoked");

        assert!(!panel.take_acted(), "automation never closes the drawer");
    }

    #[test]
    fn a_script_hook_click_reports_the_engine_unavailable() {
        let dir = tempfile::tempdir().expect("tempdir");
        let hook = ButtonAction::RunScriptHook(ScriptHookId("backup".into()));
        let mut panel = panel_with(&dir, vec![bar("Ops", &[("Backup", hook)])]);
        let sink = Recorder::default();

        let _ = panel.update(Message::Pressed(0), &sink);

        assert_eq!(
            panel.notice.as_deref(),
            Some("The script engine is not available")
        );
        assert!(sink.written().is_empty());
    }

    #[test]
    fn a_session_override_changes_only_that_sessions_bar() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (lab, prod) = (bar("Lab", &[]), bar("Prod", &[]));
        let (lab_id, prod_id) = (lab.id, prod.id);
        let mut panel = panel_with(&dir, vec![lab, prod]);
        let (one, two) = (SessionId::random(), SessionId::random());
        let sink = Recorder::default();
        panel.assignments.default_bar = Some(lab_id);

        panel.set_active(Some(active(Some(one))));
        let _ = panel.update(
            Message::BarPicked(BarChoice {
                id: prod_id,
                name: "Prod".into(),
            }),
            &sink,
        );

        assert_eq!(panel.shown().map(|bar| bar.id), Some(prod_id));
        panel.set_active(Some(active(Some(two))));
        assert_eq!(panel.shown().map(|bar| bar.id), Some(lab_id));

        panel.set_active(Some(active(Some(one))));
        let _ = panel.update(Message::UseDefault, &sink);
        assert_eq!(panel.shown().map(|bar| bar.id), Some(lab_id));
    }

    #[test]
    fn assignments_and_bars_are_read_back_when_the_panel_reopens() {
        let dir = tempfile::tempdir().expect("tempdir");
        let lab = bar("Lab", &[("Ping", send("ping"))]);
        let lab_id = lab.id;
        let mut panel = panel_with(&dir, vec![lab]);
        let session = SessionId::random();
        panel.assignments.set_override(session, lab_id);
        panel.save_assignments();

        let mut reopened = ButtonBarPanel::default();
        reopened.open(dir.path(), dir.path(), VaultSlot::default());
        reopened.set_active(Some(active(Some(session))));

        assert_eq!(reopened.shown().map(|bar| bar.id), Some(lab_id));
        assert_eq!(reopened.notice, None);
    }

    #[test]
    fn an_exported_bar_imports_into_a_fresh_install_and_resolves_against_its_vault() {
        let credential = CredentialRef::random();
        let source_dir = tempfile::tempdir().expect("tempdir");
        let login = bar(
            "Login",
            &[("Password", send(&format!("{{vault:{}}}\\r", credential.0)))],
        );
        let panel = panel_with(&source_dir, vec![login]);
        let exported = BarExport::from_bars(panel.bars.iter())
            .to_toml()
            .expect("export");
        assert!(!exported.contains(PASSWORD), "an export holds no secret");

        // A fresh install with an empty vault: the reference is kept but cannot resolve.
        let fresh_dir = tempfile::tempdir().expect("tempdir");
        let mut fresh = panel_with(&fresh_dir, Vec::new());
        fresh.set_active(Some(active(None)));
        let _ = fresh.update(Message::ClipboardRead(Some(exported)), &Recorder::default());
        assert_eq!(fresh.notice.as_deref(), Some("Imported 1 button bar"));
        let sink = Recorder::default();
        let _ = fresh.update(Message::Pressed(0), &sink);
        assert!(sink.written().is_empty());
        assert_eq!(
            fresh.notice.as_deref(),
            Some("The vault is locked or not available")
        );

        // Once the vault holds the credential, the same button writes the password.
        fresh.secrets = Box::new(OneCredential(credential));
        let _ = fresh.update(Message::Pressed(0), &sink);
        assert_eq!(sink.written(), format!("{PASSWORD}\r").into_bytes());
        assert_eq!(
            fresh.assignments.default_bar,
            fresh.bars.first().map(|bar| bar.id),
            "the first imported bar becomes the default"
        );
    }

    #[test]
    fn importing_a_bar_with_an_unknown_hook_adds_nothing_and_says_why() {
        let dir = tempfile::tempdir().expect("tempdir");
        let hook = ButtonAction::RunScriptHook(ScriptHookId("backup".into()));
        let text = BarExport::from_bars([&bar("Ops", &[("Backup", hook)])])
            .to_toml()
            .expect("export");
        let mut panel = panel_with(&dir, Vec::new());

        let _ = panel.update(Message::ClipboardRead(Some(text)), &Recorder::default());

        assert!(panel.bars.is_empty());
        assert!(
            panel
                .notice
                .as_deref()
                .is_some_and(|notice| notice.contains("backup") && notice.contains("Not imported"))
        );
    }

    fn member(n: u64, name: &str, session: SessionId, connected: bool) -> ActiveSession {
        let mut member = active(Some(session));
        member.tab = TabId::test(n);
        member.connected = connected;
        member.context.session = name.into();
        member.context.host = Some(format!("10.0.0.{n}"));
        member
    }

    /// A panel whose "Send to" is a saved group of `group_sessions`, with `members` open.
    fn group_panel(
        dir: &tempfile::TempDir,
        bars: Vec<ButtonBar>,
        members: &[ActiveSession],
        group_sessions: &[SessionId],
    ) -> ButtonBarPanel {
        let mut panel = panel_with(dir, bars);
        let group = BroadcastGroup {
            id: BroadcastGroupId::random(),
            name: "Core".into(),
            session_ids: group_sessions.to_vec(),
            schema_version: BroadcastGroup::SCHEMA_VERSION,
        };
        TypedStore::<BroadcastGroup>::open(dir.path(), 3)
            .expect("group store")
            .save(&group)
            .expect("save group");
        let mut open = OpenTabs::default();
        open.context.saved_sessions = members
            .iter()
            .filter_map(|member| Some((member.tab, member.session?)))
            .collect();
        panel.set_open(open);
        panel.refresh_groups();
        let _ = panel.update(
            Message::SendToPicked(SendChoice::Group(group.id, group.name)),
            &Recorder::default(),
        );
        panel
    }

    fn set_threshold(dir: &tempfile::TempDir, threshold: usize) {
        SingletonStore::<BroadcastPrefs>::open(dir.path(), PREFS_FILE, 3)
            .expect("prefs store")
            .save(&BroadcastPrefs {
                confirm_threshold: threshold,
                ..BroadcastPrefs::default()
            })
            .expect("save prefs");
    }

    #[test]
    fn a_group_plan_has_one_plan_per_connected_target_and_names_the_rest() {
        let text = EscapedString::parse("ping {host}\\r").expect("parses");
        let targets = [
            member(1, "sw1", SessionId::random(), true),
            member(2, "sw2", SessionId::random(), false),
            member(3, "sw3", SessionId::random(), true),
        ];

        let send = GroupSend::plan(&text, &targets, Vec::new());

        assert_eq!(
            send.plans.iter().map(|plan| plan.tab).collect::<Vec<_>>(),
            [TabId::test(1), TabId::test(3)]
        );
        assert_eq!(send.not_connected, ["sw2"]);
        let prefs = |confirm_threshold| BroadcastPrefs {
            confirm_threshold,
            ..BroadcastPrefs::default()
        };
        assert!(
            !send.needs_confirmation(&prefs(2)),
            "two sessions are not more than two"
        );
        assert!(
            send.needs_confirmation(&prefs(1)),
            "the disconnected target does not count, the two connected ones do"
        );
    }

    #[test]
    fn a_group_click_resolves_the_string_per_session_and_skips_the_disconnected() {
        let dir = tempfile::tempdir().expect("tempdir");
        set_threshold(&dir, 5);
        let ids: Vec<_> = (0..4).map(|_| SessionId::random()).collect();
        let members = [
            member(1, "sw1", ids[0], true),
            member(2, "sw2", ids[1], true),
            member(3, "sw3", ids[2], false),
        ];
        // The group also names a saved session that has no open tab, and a tab is open that
        // the group does not name.
        let mut panel = group_panel(
            &dir,
            vec![bar("Diag", &[("Ping", send("ping {host} {session}\\r"))])],
            &members,
            &[ids[0], ids[1], ids[2], ids[3]],
        );
        let outsider = member(4, "sw4", SessionId::random(), true);
        let sink = Recorder::with_sessions(vec![
            members[0].clone(),
            members[1].clone(),
            members[2].clone(),
            outsider,
        ]);

        let _ = panel.update(Message::Pressed(0), &sink);

        assert_eq!(sink.written_to(TabId::test(1)), b"ping 10.0.0.1 sw1\r");
        assert_eq!(sink.written_to(TabId::test(2)), b"ping 10.0.0.2 sw2\r");
        assert!(sink.written_to(TabId::test(3)).is_empty());
        assert!(sink.written_to(TabId::test(4)).is_empty());
        assert_eq!(
            panel.notice.as_deref(),
            Some("Sent to 2 sessions; not connected: sw3")
        );
    }

    fn vnc_member(n: u64, name: &str, session: SessionId) -> ActiveSession {
        let mut member = member(n, name, session, true);
        member.focus = FocusKind::Vnc;
        member
    }

    fn typed_text(pieces: &[Piece<'static>]) -> String {
        pieces
            .iter()
            .map(|piece| match piece {
                Piece::Text(text) => text.to_string(),
                Piece::Key(key) => format!("{{{key}}}"),
            })
            .collect()
    }

    #[test]
    fn a_click_on_a_vnc_tab_types_its_text_and_keys_and_writes_no_bytes() {
        let dir = tempfile::tempdir().expect("tempdir");
        let credential = CredentialRef::random();
        let login = bar(
            "Login",
            &[(
                "Login",
                send(&format!(
                    "ls {{host}}{{key:ctrl-c}}{{vault:{}}}\\r",
                    credential.0
                )),
            )],
        );
        let mut panel = panel_with(&dir, vec![login]);
        panel.secrets = Box::new(OneCredential(credential));
        let mut tab = active(None);
        tab.focus = FocusKind::Vnc;
        panel.set_active(Some(tab));
        let sink = Recorder::default();

        let _ = panel.update(Message::Pressed(0), &sink);

        assert!(sink.written().is_empty(), "a desktop gets keys, not bytes");
        let typed = sink.typed.borrow();
        assert_eq!(typed.len(), 1);
        assert_eq!(
            typed_text(&typed[0].1),
            format!("ls 10.0.0.1{{ctrl-c}}{PASSWORD}\r")
        );
        assert_eq!(panel.notice, None);
    }

    #[test]
    fn a_click_on_a_tab_that_refuses_input_fails_with_the_reason() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut panel = panel_with(&dir, vec![bar("Diag", &[("Ping", send("ping"))])]);
        let mut tab = active(None);
        tab.focus = FocusKind::Vnc;
        panel.set_active(Some(tab));
        let sink = Recorder {
            refusal: Some(Refusal::ViewOnly),
            ..Recorder::default()
        };

        let _ = panel.update(Message::Pressed(0), &sink);

        assert!(sink.typed.borrow().is_empty());
        assert_eq!(
            panel.notice.as_deref(),
            Some(strings::desktop_send_refused(false, Refusal::ViewOnly).as_str())
        );
    }

    #[test]
    fn a_group_of_a_terminal_and_a_vnc_tab_gets_bytes_and_keys_and_the_confirmation_says_so() {
        let dir = tempfile::tempdir().expect("tempdir");
        set_threshold(&dir, 1);
        let ids = [SessionId::random(), SessionId::random()];
        let members = [
            member(1, "sw1", ids[0], true),
            vnc_member(2, "desk", ids[1]),
        ];
        let mut panel = group_panel(
            &dir,
            vec![bar("Diag", &[("Ping", send("ping\\r"))])],
            &members,
            &ids,
        );
        let sink = Recorder::with_sessions(members.to_vec());

        let _ = panel.update(Message::Pressed(0), &sink);

        let asked = panel.pending.as_ref().expect("asks first").send.desktops();
        assert_eq!(asked, 1);
        assert!(
            strings::button_bars_confirm_title("Ping", 2, asked)
                .contains(strings::DESKTOP_TYPED_KEYS_HINT)
        );
        let _ = panel.update(Message::Confirmed, &sink);
        assert_eq!(sink.written_to(TabId::test(1)), b"ping\r");
        assert!(sink.written_to(TabId::test(2)).is_empty());
        let typed = sink.typed.borrow();
        assert_eq!(typed.len(), 1);
        assert_eq!(typed[0].0, TabId::test(2));
        assert_eq!(typed_text(&typed[0].1), "ping\r");
    }

    #[test]
    fn a_group_of_a_terminal_a_vnc_and_an_rdp_tab_reaches_all_three() {
        let dir = tempfile::tempdir().expect("tempdir");
        set_threshold(&dir, 1);
        let ids = [
            SessionId::random(),
            SessionId::random(),
            SessionId::random(),
        ];
        let mut rdp = vnc_member(3, "win", ids[2]);
        rdp.focus = FocusKind::Rdp;
        let members = [
            member(1, "sw1", ids[0], true),
            vnc_member(2, "desk", ids[1]),
            rdp,
        ];
        let mut panel = group_panel(
            &dir,
            vec![bar("Diag", &[("Ping", send("ping\r"))])],
            &members,
            &ids,
        );
        let sink = Recorder::with_sessions(members.to_vec());

        let _ = panel.update(Message::Pressed(0), &sink);

        let asked = panel.pending.as_ref().expect("asks first").send.desktops();
        assert_eq!(asked, 2, "both desktops count towards the warning");
        let _ = panel.update(Message::Confirmed, &sink);
        assert_eq!(sink.written_to(TabId::test(1)), b"ping\r");
        let typed = sink.typed.borrow();
        let tabs: Vec<_> = typed.iter().map(|(tab, _)| *tab).collect();
        assert_eq!(tabs, [TabId::test(2), TabId::test(3)]);
        assert_eq!(typed_text(&typed[1].1), "ping\r");
        assert_eq!(
            panel.notice.as_deref(),
            Some("Sent to 3 sessions"),
            "no tab of the group takes no text"
        );
    }

    #[test]
    fn a_group_with_a_vnc_tab_under_the_threshold_is_not_asked_about() {
        let dir = tempfile::tempdir().expect("tempdir");
        set_threshold(&dir, 5);
        let ids = [SessionId::random(), SessionId::random()];
        let members = [vnc_member(1, "a", ids[0]), vnc_member(2, "b", ids[1])];
        let mut panel = group_panel(
            &dir,
            vec![bar("Diag", &[("Ping", send("x"))])],
            &members,
            &ids,
        );
        let sink = Recorder::with_sessions(members.to_vec());

        let _ = panel.update(Message::Pressed(0), &sink);

        assert!(panel.pending.is_none());
        assert_eq!(sink.typed.borrow().len(), 2);
    }

    #[test]
    fn a_group_with_no_open_session_sends_nothing_and_says_so() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut panel = group_panel(
            &dir,
            vec![bar("Diag", &[("Ping", send("ping"))])],
            &[],
            &[SessionId::random()],
        );
        let sink = Recorder::default();

        let _ = panel.update(Message::Pressed(0), &sink);

        assert!(sink.written().is_empty());
        assert_eq!(
            panel.notice.as_deref(),
            Some(strings::BUTTON_BARS_GROUP_NOT_OPEN)
        );
    }

    #[test]
    fn more_sessions_than_the_threshold_wait_for_a_confirmation() {
        let dir = tempfile::tempdir().expect("tempdir");
        set_threshold(&dir, 1);
        let ids = [SessionId::random(), SessionId::random()];
        let members = [
            member(1, "sw1", ids[0], true),
            member(2, "sw2", ids[1], true),
        ];
        let mut panel = group_panel(
            &dir,
            vec![bar("Diag", &[("Ping", send("ping\\r"))])],
            &members,
            &ids,
        );
        let sink = Recorder::with_sessions(members.to_vec());

        let _ = panel.update(Message::Pressed(0), &sink);
        assert!(
            sink.written().is_empty(),
            "nothing is sent before the answer"
        );
        assert!(panel.pending.is_some());
        let _ = panel.update(Message::PromptCancelled, &sink);
        assert!(sink.written().is_empty() && panel.pending.is_none());

        let _ = panel.update(Message::Pressed(0), &sink);
        let _ = panel.update(Message::Confirmed, &sink);
        assert_eq!(sink.written_to(TabId::test(1)), b"ping\r");
        assert_eq!(sink.written_to(TabId::test(2)), b"ping\r");
        assert!(panel.pending.is_none());
    }

    #[test]
    fn a_group_of_two_sessions_asks_at_the_default_and_never_at_zero() {
        let ids = [SessionId::random(), SessionId::random()];
        let members = [
            member(1, "sw1", ids[0], true),
            member(2, "sw2", ids[1], true),
        ];
        for (threshold, asks) in [(None, true), (Some(0), false), (Some(2), false)] {
            let dir = tempfile::tempdir().expect("tempdir");
            if let Some(threshold) = threshold {
                set_threshold(&dir, threshold);
            }
            let mut panel = group_panel(
                &dir,
                vec![bar("Diag", &[("Ping", send("ping"))])],
                &members,
                &ids,
            );
            let sink = Recorder::with_sessions(members.to_vec());

            let _ = panel.update(Message::Pressed(0), &sink);

            assert_eq!(panel.pending.is_some(), asks, "{threshold:?}");
            assert_eq!(sink.written().is_empty(), asks, "{threshold:?}");
        }
    }

    #[test]
    fn a_group_at_the_threshold_is_sent_without_asking() {
        let dir = tempfile::tempdir().expect("tempdir");
        set_threshold(&dir, 2);
        let ids = [SessionId::random(), SessionId::random()];
        let members = [
            member(1, "sw1", ids[0], true),
            member(2, "sw2", ids[1], true),
        ];
        let mut panel = group_panel(
            &dir,
            vec![bar("Diag", &[("Ping", send("ping"))])],
            &members,
            &ids,
        );
        let sink = Recorder::with_sessions(members.to_vec());

        let _ = panel.update(Message::Pressed(0), &sink);

        assert!(panel.pending.is_none());
        assert_eq!(sink.written(), b"pingping");
    }

    #[test]
    fn a_group_prompt_is_asked_once_and_confirmed_before_it_reaches_every_session() {
        use crate::panels::focus_probe::{Probe, named};

        let dir = tempfile::tempdir().expect("tempdir");
        set_threshold(&dir, 1);
        let ids = [SessionId::random(), SessionId::random()];
        let members = [
            member(1, "sw1", ids[0], true),
            member(2, "sw2", ids[1], true),
        ];
        let mut panel = group_panel(
            &dir,
            vec![bar("Net", &[("VLAN", send("vlan {prompt:Id|10} {host}"))])],
            &members,
            &ids,
        );
        let sink = Recorder::with_sessions(members.to_vec());

        let _ = panel.update(Message::Pressed(0), &sink);
        assert_eq!(panel.pending.as_ref().map(|p| p.prompts.len()), Some(1));
        let _ = panel.update(Message::PromptEdited(0, "42".into()), &sink);
        let to_confirm = panel.update(Message::PromptSubmitted, &sink);
        assert!(sink.written().is_empty(), "the count is still to confirm");
        let pending = panel.pending.as_ref().expect("asks to confirm");
        assert!(pending.prompts.is_empty() && pending.values.is_empty());
        // The confirmation is a popup of its own kind, started on its safe Cancel.
        let mut probe = Probe::new(panel.question().expect("asks").view());
        assert_eq!(probe.apply(to_confirm), 1);
        assert_eq!(probe.focused(), Some(named(popup::focus_id(CONFIRM_POPUP))));
        drop(probe);
        let _ = panel.update(Message::Confirmed, &sink);

        assert_eq!(sink.written_to(TabId::test(1)), b"vlan 42 10.0.0.1");
        assert_eq!(sink.written_to(TabId::test(2)), b"vlan 42 10.0.0.2");
    }

    #[test]
    fn the_prompts_are_a_popup_that_starts_on_the_first_field() {
        use iced::keyboard::key::Named;

        use crate::dialogs::keys::harness::{Ui, press};
        use crate::panels::focus_probe::{Probe, named};

        let dir = tempfile::tempdir().expect("tempdir");
        let mut panel = panel_with(
            &dir,
            vec![bar("Net", &[("V", send("{prompt:Id} {prompt:Vlan}"))])],
        );
        panel.set_active(Some(active(None)));
        let sink = Recorder::default();
        let stops = |panel: &ButtonBarPanel| Ui::new(panel.content()).focusables().len();
        let before = stops(&panel);

        let focus = panel.update(Message::Pressed(0), &sink);

        assert_eq!(
            stops(&panel),
            before,
            "the panel's buttons stay as they were"
        );
        let mut probe = Probe::new(panel.question().expect("asks").view());
        assert_eq!(probe.apply(focus), 1);
        assert_eq!(
            probe.focused(),
            Some(named(ButtonBarPanel::prompt_field_id(0)))
        );
        drop(probe);

        let mut ui = Ui::new(panel.question().expect("asks").view());
        ui.focus(ButtonBarPanel::prompt_field_id(0));
        let sent = ui.tap(Named::Enter);
        assert!(
            matches!(sent.as_slice(), [Message::PromptSubmitted]),
            "Enter in a field submits: {sent:?}"
        );
        let sent = ui.send(&[press(Named::Escape, false)], None);
        assert!(
            matches!(sent.as_slice(), [Message::PromptCancelled]),
            "{sent:?}"
        );
        assert_eq!(ui.focusables().len(), 4, "two fields, Cancel and Send");
    }

    #[test]
    fn a_confirmation_does_not_answer_a_prompt() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut panel = panel_with(&dir, vec![bar("Net", &[("V", send("{prompt:Id}"))])]);
        panel.set_active(Some(active(None)));
        let sink = Recorder::default();

        let _ = panel.update(Message::Pressed(0), &sink);
        let _ = panel.update(Message::Confirmed, &sink);

        assert!(sink.written().is_empty());
        assert!(panel.pending.is_some(), "the prompt is still open");
    }

    #[test]
    fn a_deleted_group_falls_back_to_the_session() {
        let dir = tempfile::tempdir().expect("tempdir");
        let session = SessionId::random();
        let mut panel = group_panel(
            &dir,
            Vec::new(),
            &[member(1, "sw1", session, true)],
            &[session],
        );
        assert!(matches!(panel.send_to, SendChoice::Group(..)));

        let store = TypedStore::<BroadcastGroup>::open(dir.path(), 3).expect("group store");
        for id in store.list().expect("list") {
            store.delete(id).expect("delete");
        }
        panel.refresh_groups();

        assert_eq!(panel.send_to, SendChoice::ThisSession);
        assert!(panel.groups.is_empty());
    }

    /// A session window of Session-list mode or a tab of Central mode, as the bar sees them.
    mod follow {
        use iced::window;
        use transitus_core::settings::WindowMode;
        use transitus_term::security_gate::{EscapePolicy, SharedEscapePolicy};

        use super::super::*;
        use crate::settings_screen::SettingsModel;
        use crate::window_modes;
        use crate::windows;
        use crate::workspace::Content;

        struct Rig {
            modes: WindowModes,
            settings: SettingsModel,
            _dir: tempfile::TempDir,
        }

        impl Rig {
            fn new(mode: WindowMode) -> Self {
                let dir = tempfile::tempdir().expect("tempdir");
                let settings = SettingsModel::load(dir.path());
                let (mut modes, _open) =
                    WindowModes::new(mode, SharedEscapePolicy::new(EscapePolicy::default()));
                let main = modes.main_window();
                if let Some(workspace) = modes.workspace_mut(main) {
                    workspace.close_all();
                    workspace.take_events();
                }
                Self {
                    modes,
                    settings,
                    _dir: dir,
                }
            }

            fn open(&mut self, title: &str) -> (window::Id, TabId) {
                let content = Content::Placeholder { kind: "x".into() };
                let (placement, _task) = self.modes.open_session(title, None, content);
                (placement.window, placement.tab)
            }

            fn focus(&mut self, id: window::Id) {
                let message = window_modes::Message::Window(windows::Message::Event(
                    id,
                    window::Event::Focused,
                ));
                let _ = self.modes.update(message, &mut self.settings);
            }

            fn target(&self) -> Option<TabId> {
                ActiveSession::follow_tab(&self.modes)
            }
        }

        #[test]
        fn session_list_mode_follows_the_focused_session_window() {
            let mut rig = Rig::new(WindowMode::SessionList);
            let (first, a) = rig.open("a");
            let (second, b) = rig.open("b");
            assert!(rig.modes.main_workspace().is_none(), "the list has no tabs");

            rig.focus(first);
            assert_eq!(rig.target(), Some(a));
            rig.focus(second);
            assert_eq!(rig.target(), Some(b));
            rig.focus(first);
            assert_eq!(rig.target(), Some(a));
        }

        #[test]
        fn focusing_the_window_without_tabs_keeps_the_last_used_session() {
            let mut rig = Rig::new(WindowMode::SessionList);
            let (first, _a) = rig.open("a");
            let (second, b) = rig.open("b");
            rig.focus(first);
            rig.focus(second);

            let main = rig.modes.main_window();
            rig.focus(main);

            assert_eq!(rig.target(), Some(b), "the most recently used one");
        }

        #[test]
        fn a_focused_window_is_followed_whatever_its_tab_shows() {
            let mut rig = Rig::new(WindowMode::SessionList);
            let (first, _a) = rig.open("a");
            let (second, other) = rig.open("not a session");
            rig.focus(first);
            rig.focus(second);

            assert_eq!(rig.target(), Some(other));
        }

        #[test]
        fn central_mode_follows_the_active_tab_and_never_a_hidden_one() {
            let mut rig = Rig::new(WindowMode::Central);
            let (main, hidden) = rig.open("router");
            let (_, notes) = rig.open("notes");
            rig.focus(main);

            assert_eq!(rig.target(), Some(notes));
            assert_ne!(rig.target(), Some(hidden));
        }
    }

    #[test]
    fn invoke_runs_a_button_of_any_bar_against_the_given_tab() {
        let dir = tempfile::tempdir().expect("tempdir");
        let lab = bar("Lab", &[("Ping", send("lab"))]);
        let prod = bar(
            "Prod",
            &[("Up", send("up")), ("Ping", send("ping {host}\\r"))],
        );
        let prod_id = prod.id;
        let mut panel = panel_with(&dir, vec![lab, prod]);
        panel.set_active(Some(active(None)));
        let other = member(2, "sw2", SessionId::random(), true);
        let sink = Recorder::with_sessions(vec![active(None), other]);
        assert_ne!(panel.shown().map(|bar| bar.id), Some(prod_id));

        let _ = panel
            .invoke(
                TabId::test(2),
                prod_id,
                1,
                None,
                &VaultAccess::none(),
                &sink,
            )
            .expect("invoked");

        assert_eq!(sink.written_to(TabId::test(2)), b"ping 10.0.0.2\r");
        assert!(sink.written_to(TabId::test(1)).is_empty());
        assert_eq!(panel.notice, None, "a call is not a click");
    }

    #[test]
    fn invoke_says_why_a_button_cannot_run() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ops = bar(
            "Ops",
            &[("Ping", send("ping")), ("Ask", send("{prompt:Id}"))],
        );
        let ops_id = ops.id;
        let mut panel = panel_with(&dir, vec![ops]);
        let offline = member(3, "sw3", SessionId::random(), false);
        let sink = Recorder::with_sessions(vec![active(None), offline]);
        let tab = TabId::test(1);

        let mut invoke = |tab, bar, index| {
            panel
                .invoke(tab, bar, index, None, &VaultAccess::none(), &sink)
                .err()
        };

        assert_eq!(
            invoke(tab, ButtonBarId::random(), 0),
            Some(InvokeError::NoSuchBar)
        );
        assert_eq!(invoke(tab, ops_id, 2), Some(InvokeError::NoSuchButton));
        assert_eq!(
            invoke(TabId::test(9), ops_id, 0),
            Some(InvokeError::NoSuchTab)
        );
        assert_eq!(
            invoke(TabId::test(3), ops_id, 0),
            Some(InvokeError::Refused(Reason::NotConnected))
        );
        assert_eq!(
            invoke(tab, ops_id, 1),
            Some(InvokeError::MissingAnswers(vec!["Id".to_owned()]))
        );
        assert!(sink.written().is_empty(), "a refused call writes nothing");
    }

    fn answers(given: &[(&str, &str)], use_defaults: bool) -> ButtonAnswers {
        ButtonAnswers::new(
            Some(
                given
                    .iter()
                    .map(|(label, value)| ((*label).to_owned(), (*value).to_owned()))
                    .collect(),
            ),
            use_defaults,
        )
        .expect("valid answers")
    }

    /// Invokes button 0 of a bar holding `text` on a connected tab and returns what was
    /// written or why nothing was.
    fn invoke_text(text: &str, given: Option<&ButtonAnswers>) -> Result<Vec<u8>, InvokeError> {
        let dir = tempfile::tempdir().expect("tempdir");
        let ops = bar("Ops", &[("Run", send(text))]);
        let ops_id = ops.id;
        let mut panel = panel_with(&dir, vec![ops]);
        let sink = Recorder::with_sessions(vec![active(None)]);

        let _ = panel.invoke(
            TabId::test(1),
            ops_id,
            0,
            given,
            &VaultAccess::none(),
            &sink,
        )?;

        Ok(sink.written())
    }

    #[test]
    fn invoke_answers_a_prompt_from_the_call_or_from_its_default() {
        let text = "echo {prompt:Name|world}";

        assert_eq!(
            invoke_text(text, Some(&answers(&[("Name", "Rick")], false))),
            Ok(b"echo Rick".to_vec())
        );
        assert_eq!(
            invoke_text(text, Some(&answers(&[], true))),
            Ok(b"echo world".to_vec())
        );
        assert_eq!(
            invoke_text(text, Some(&answers(&[("Name", "")], false))),
            Ok(b"echo ".to_vec()),
            "an empty answer is an answer"
        );
    }

    #[test]
    fn invoke_without_answers_fails_listing_the_unanswered_prompts() {
        let text = "{prompt:Host} {prompt:User|root} {prompt:Port|22}";
        let given = answers(&[("Port", "2222")], false);

        assert_eq!(
            invoke_text(text, None),
            Err(InvokeError::MissingAnswers(vec![
                "Host".to_owned(),
                "User".to_owned(),
                "Port".to_owned()
            ]))
        );
        assert_eq!(
            invoke_text(text, Some(&given)),
            Err(InvokeError::MissingAnswers(vec![
                "Host".to_owned(),
                "User".to_owned()
            ]))
        );
        assert_eq!(
            invoke_text(text, Some(&answers(&[("Port", "2222")], true))),
            Ok(b" root 2222".to_vec())
        );
    }

    #[test]
    fn invoke_refuses_an_answer_the_button_does_not_ask() {
        let unknown = answers(&[("Name", "Rick"), ("Other", "x")], true);

        assert_eq!(
            invoke_text("{prompt:Name}", Some(&unknown)),
            Err(InvokeError::UnknownAnswer("Other".to_owned()))
        );
        assert_eq!(
            invoke_text("plain", Some(&answers(&[("Name", "Rick")], false))),
            Err(InvokeError::UnknownAnswer("Name".to_owned()))
        );
        assert_eq!(
            invoke_text("plain", Some(&answers(&[], true))),
            Ok(b"plain".to_vec()),
            "use_defaults alone is harmless"
        );
    }

    #[test]
    fn invoke_refuses_answers_for_a_script_button_before_running_it() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ops = bar_with_hook_args("Ops", quick_args());
        let ops_id = ops.id;
        let mut panel = panel_with(&dir, vec![ops]);
        let sink = Recorder::with_sessions(vec![active(None)]);
        let hooks = RecordingHooks::default();
        panel.set_hooks(Box::new(hooks.clone()));

        let result = panel.invoke(
            TabId::test(1),
            ops_id,
            0,
            Some(&answers(&[("Name", "x")], false)),
            &VaultAccess::none(),
            &sink,
        );

        assert_eq!(
            result.err(),
            Some(InvokeError::UnknownAnswer("Name".to_owned()))
        );
        assert!(hooks.0.borrow().is_empty());
    }

    #[test]
    fn invoke_writes_up_to_a_delay_and_hands_back_the_rest() {
        let dir = tempfile::tempdir().expect("tempdir");
        let seq = bar("Seq", &[("Seq", send("a{delay:1s}b"))]);
        let seq_id = seq.id;
        let mut panel = panel_with(&dir, vec![seq]);
        let sink = Recorder::with_sessions(vec![active(None)]);

        let _rest = panel
            .invoke(TabId::test(1), seq_id, 0, None, &VaultAccess::none(), &sink)
            .expect("invoked");

        assert_eq!(sink.written(), b"a");
    }

    type Ran = std::rc::Rc<RefCell<Vec<(String, BTreeMap<String, String>)>>>;
    /// What each press asked for: whether to ask for values and the tab it was pressed in.
    type Presses = std::rc::Rc<RefCell<Vec<(bool, Option<HookTab>)>>>;

    /// A script engine that records the hooks it is asked to run with their arguments.
    #[derive(Clone, Default)]
    struct RecordingHooks(Ran, Presses);

    impl ScriptHooks for RecordingHooks {
        fn is_registered(&self, _hook: &ScriptHookId) -> bool {
            true
        }

        fn run(
            &self,
            hook: &ScriptHookId,
            args: &HookArgs,
            ask: bool,
            tab: Option<HookTab>,
        ) -> Result<(), transitus_core::button_bar::HookError> {
            self.1.borrow_mut().push((ask, tab));
            self.0.borrow_mut().push((hook.0.clone(), args.to_map()));
            Ok(())
        }
    }

    fn quick_args() -> HookArgs {
        HookArgs::new(vec![
            HookArg::parse("mode=quick").expect("arg"),
            HookArg::parse("target=a=b").expect("arg"),
        ])
        .expect("args")
    }

    fn expected_args() -> BTreeMap<String, String> {
        BTreeMap::from([
            ("mode".to_owned(), "quick".to_owned()),
            ("target".to_owned(), "a=b".to_owned()),
        ])
    }

    /// A bar with one script button that carries `args`.
    fn bar_with_hook_args(name: &str, args: HookArgs) -> ButtonBar {
        let hook = ButtonAction::RunScriptHook(ScriptHookId("backup.lua".into()));
        let mut ops = bar(name, &[("Backup", hook)]);
        ops.buttons[0].hook_args = args;
        ops
    }

    #[test]
    fn invoke_runs_a_script_hook_with_its_arguments_and_reports_a_failing_one() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ops = bar_with_hook_args("Ops", quick_args());
        let ops_id = ops.id;
        let mut panel = panel_with(&dir, vec![ops]);
        let sink = Recorder::with_sessions(vec![active(None)]);
        let hooks = RecordingHooks::default();

        assert!(matches!(
            panel.invoke(TabId::test(1), ops_id, 0, None, &VaultAccess::none(), &sink),
            Err(InvokeError::Failed(reason)) if reason == "The script engine is not available"
        ));
        panel.set_hooks(Box::new(hooks.clone()));
        let _ = panel
            .invoke(TabId::test(1), ops_id, 0, None, &VaultAccess::none(), &sink)
            .expect("hook runs");

        assert_eq!(
            *hooks.0.borrow(),
            [("backup.lua".to_owned(), expected_args())]
        );
    }

    #[test]
    fn pressing_a_script_button_hands_its_arguments_to_the_hook() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut panel = panel_with(&dir, vec![bar_with_hook_args("Ops", quick_args())]);
        let sink = Recorder::default();
        let hooks = RecordingHooks::default();
        panel.set_hooks(Box::new(hooks.clone()));

        let _ = panel.update(Message::Pressed(0), &sink);

        assert_eq!(
            *hooks.0.borrow(),
            [("backup.lua".to_owned(), expected_args())]
        );
    }

    #[test]
    fn pressing_a_script_button_hands_over_the_ask_flag_and_the_tab_the_bar_acts_on() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut ops = bar_with_hook_args("Ops", quick_args());
        ops.buttons[0].hook_ask = true;
        let mut panel = panel_with(&dir, vec![ops]);
        let sink = Recorder::default();
        let hooks = RecordingHooks::default();
        panel.set_hooks(Box::new(hooks.clone()));

        let _ = panel.update(Message::Pressed(0), &sink);
        let mut shown = active(None);
        shown.tab = TabId::test(7);
        panel.set_active(Some(shown));
        let _ = panel.update(Message::Pressed(0), &sink);

        assert_eq!(
            *hooks.1.borrow(),
            [(true, None), (true, Some(HookTab(TabId::test(7).get())))]
        );
    }

    #[test]
    fn invoke_hands_over_the_buttons_flag_and_the_invoked_tab() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ops = bar_with_hook_args("Ops", quick_args());
        let ops_id = ops.id;
        let mut panel = panel_with(&dir, vec![ops]);
        let sink = Recorder::with_sessions(vec![active(None)]);
        let hooks = RecordingHooks::default();
        panel.set_hooks(Box::new(hooks.clone()));

        let _ = panel.update(Message::Pressed(0), &sink);
        let _ = panel
            .invoke(TabId::test(1), ops_id, 0, None, &VaultAccess::none(), &sink)
            .expect("hook runs");

        assert_eq!(
            *hooks.1.borrow(),
            [(false, None), (false, Some(HookTab(TabId::test(1).get())))]
        );
    }

    #[test]
    fn a_script_button_without_arguments_runs_with_none() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut panel = panel_with(&dir, vec![bar_with_hook_args("Ops", HookArgs::default())]);
        let sink = Recorder::default();
        let hooks = RecordingHooks::default();
        panel.set_hooks(Box::new(hooks.clone()));

        let _ = panel.update(Message::Pressed(0), &sink);

        assert_eq!(
            *hooks.0.borrow(),
            [("backup.lua".to_owned(), BTreeMap::new())]
        );
    }

    /// The drawer as it is on screen: the header controls above the body.
    fn header_and_body(panel: &ButtonBarPanel) -> Element<'_, crate::app::Message> {
        iced::widget::column![
            PanelHost::header_actions(panel).expect("header controls"),
            PanelHost::view(panel)
        ]
        .into()
    }

    /// The widget that holds keyboard focus after the panel's `focus_changed(true)` task ran
    /// against its real view.
    fn focused_after_focus_gained(panel: &mut ButtonBarPanel) -> Option<String> {
        use crate::panels::focus_probe::Probe;

        let gained = PanelHost::focus_changed(panel, true);
        let mut probe = Probe::new(header_and_body(panel));
        probe.apply(gained);
        probe.focused()
    }

    #[test]
    fn focusing_the_panel_lands_on_the_bar_picker() {
        use crate::panels::focus_probe::named;

        let dir = tempfile::tempdir().expect("tempdir");
        let mut panel = panel_with(
            &dir,
            vec![bar(
                "Ops",
                &[("Up", ButtonAction::RunScriptHook(ScriptHookId("up".into())))],
            )],
        );

        assert_eq!(
            focused_after_focus_gained(&mut panel),
            Some(named("button-bars-picker"))
        );
        let lost = PanelHost::focus_changed(&mut panel, false);
        assert_eq!(
            crate::panels::focus_probe::Probe::new(PanelHost::view(&panel)).apply(lost),
            0,
            "losing focus does not touch widgets"
        );
    }

    #[test]
    fn the_window_losing_focus_unfocuses_the_bar_picker() {
        use crate::panels::focus_probe::{Probe, named};
        use crate::panels::{BlurCause, Message as PanelMessage, Panels, Slot};

        let dir = tempfile::tempdir().expect("tempdir");
        let panel = panel_with(
            &dir,
            vec![bar(
                "Ops",
                &[("Up", ButtonAction::RunScriptHook(ScriptHookId("up".into())))],
            )],
        );
        let id = PanelHost::id(&panel);
        let mut panels = Panels::<crate::app::Message>::default();
        panels.register(panel, Slot::Bottom).expect("register");
        let _ = panels.open_drawer(&id);
        let gained = panels.update(PanelMessage::FocusNext);
        let lost = panels.blur(BlurCause::WindowUnfocus, None);

        let panel = panels.host::<ButtonBarPanel>(&id).expect("the panel");
        let mut probe = Probe::new(header_and_body(panel));
        probe.apply(gained);
        assert_eq!(probe.focused(), Some(named("button-bars-picker")));
        probe.apply(lost);
        assert_eq!(probe.focused(), None);
    }

    #[test]
    fn focusing_the_panel_without_bars_lands_on_import() {
        use crate::panels::focus_probe::named;

        let dir = tempfile::tempdir().expect("tempdir");
        let mut panel = panel_with(&dir, Vec::new());

        assert_eq!(
            focused_after_focus_gained(&mut panel),
            Some(named("button-bars-import"))
        );
    }

    /// The strip's controls with a `Lab` bar of a string button and a hook button, and a `Prod`
    /// bar after it; the session is connected unless `connected` is false.
    fn quick_panel(dir: &tempfile::TempDir, connected: bool) -> ButtonBarPanel {
        let hook = ButtonAction::RunScriptHook(ScriptHookId("up".into()));
        let mut panel = panel_with(
            dir,
            vec![
                bar("Lab", &[("Ping", send("ping")), ("Up", hook)]),
                bar("Prod", &[]),
            ],
        );
        panel.set_active(Some(ActiveSession {
            connected,
            ..active(None)
        }));
        panel
    }

    #[test]
    fn the_strip_has_the_bar_selector_then_the_shown_bars_buttons() {
        use iced::keyboard::key::Named;

        let dir = tempfile::tempdir().expect("tempdir");
        let panel = quick_panel(&dir, true);
        let quick = || PanelHost::quick_actions(&panel).expect("quick actions");
        let mut probe = crate::panels::focus_probe::Probe::new(quick());
        assert_eq!(probe.focusable_count(), 3, "selector, Ping and Up");

        let taps: Vec<String> = crate::panels::focus_probe::Probe::new(quick())
            .activate_each(Named::Space)
            .into_iter()
            .skip(1)
            .flatten()
            .map(|message| format!("{message:?}"))
            .collect();
        assert_eq!(taps, ["ButtonBar(Pressed(0))", "ButtonBar(Pressed(1))"]);
    }

    #[test]
    fn a_string_button_stays_disabled_in_the_strip_without_a_connected_session() {
        let dir = tempfile::tempdir().expect("tempdir");
        let panel = quick_panel(&dir, false);

        let mut probe =
            crate::panels::focus_probe::Probe::new(PanelHost::quick_actions(&panel).expect("some"));

        assert_eq!(probe.focusable_count(), 2, "selector and the hook button");
    }

    #[test]
    fn choosing_a_bar_in_the_strip_changes_the_shown_bar_and_takes_no_picker_id() {
        use crate::panels::focus_probe::{Probe, named};
        use iced::keyboard::key::Named;

        let dir = tempfile::tempdir().expect("tempdir");
        let mut panel = quick_panel(&dir, true);
        let sink = Recorder::default();
        assert_eq!(panel.shown().map(|bar| bar.name.as_str()), Some("Lab"));

        let picked = {
            let mut strip = Probe::new(PanelHost::quick_actions(&panel).expect("some"));
            strip.apply(widget::operation::focus::<crate::app::Message>(PICKER_ID));
            strip.focused()
        };
        assert_eq!(picked, None, "the strip's selector has no PICKER_ID");
        let taps = Probe::new(PanelHost::quick_actions(&panel).expect("some"))
            .activate_each(Named::ArrowDown);
        let Some(crate::app::Message::ButtonBar(chosen)) =
            taps.into_iter().next().and_then(|m| m.into_iter().next())
        else {
            panic!("the selector sends a bar choice");
        };
        let _ = panel.update(chosen, &sink);

        assert_eq!(panel.shown().map(|bar| bar.name.as_str()), Some("Prod"));
        let mut drawer = Probe::new(PanelHost::view(&panel));
        drawer.apply(widget::operation::focus::<crate::app::Message>(PICKER_ID));
        assert_eq!(drawer.focused(), Some(named("button-bars-picker")));
        let only_selector =
            Probe::new(PanelHost::quick_actions(&panel).expect("some")).focusable_count();
        assert_eq!(only_selector, 1, "an empty bar leaves only the selector");
    }

    const FAST_POLL: Duration = Duration::from_millis(20);

    fn shown_panel(dir: &tempfile::TempDir, bars: &[ButtonBar]) -> ButtonBarPanel {
        let outside = outside_bars(dir);
        for bar in bars {
            outside.save(bar).expect("save bar");
        }
        let mut panel = ButtonBarPanel::default();
        panel.open_polling(dir.path(), dir.path(), VaultSlot::default(), FAST_POLL);
        let _ = PanelHost::<crate::app::Message>::visibility_changed(&mut panel, true);
        panel
    }

    /// What another process opening the same directory would use.
    fn outside_bars(dir: &tempfile::TempDir) -> TypedStore<ButtonBar> {
        TypedStore::open(dir.path(), MAX_BACKUPS).expect("outside bars")
    }

    fn outside_assignments(dir: &tempfile::TempDir) -> SingletonStore<BarAssignments> {
        SingletonStore::open(dir.path(), BarAssignments::FILE_NAME, MAX_BACKUPS)
            .expect("outside assignments")
    }

    /// Ticks until `done` holds. The watcher is a polling thread, so the wait is bounded by a
    /// deadline rather than a fixed sleep.
    fn tick_until(panel: &mut ButtonBarPanel, done: impl Fn(&ButtonBarPanel) -> bool) -> bool {
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        loop {
            let _ = panel.update(Message::Tick, &Recorder::default());
            if done(panel) {
                return true;
            }
            if std::time::Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn names(panel: &ButtonBarPanel) -> Vec<&str> {
        panel.bars.iter().map(|bar| bar.name.as_str()).collect()
    }

    #[test]
    fn a_bar_written_by_another_process_appears_without_moving_the_shown_bar() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut panel = shown_panel(&dir, &[bar("Lab", &[("Ping", send("ping"))])]);
        let _ = panel.update(Message::MakeDefault, &Recorder::default());
        let lab = panel.shown().map(|bar| bar.id);

        outside_bars(&dir)
            .save(&bar("Alpha", &[("Up", send("up"))]))
            .expect("outside save");

        assert!(tick_until(&mut panel, |p| names(p) == ["Alpha", "Lab"]));
        assert_eq!(panel.shown().map(|bar| bar.id), lab, "the shown bar stays");
    }

    #[test]
    fn an_edited_bar_replaces_its_copy_and_leaves_an_open_prompt_alone() {
        let dir = tempfile::tempdir().expect("tempdir");
        let net = bar("Net", &[("Vlan", send("{prompt:Id}"))]);
        let mut panel = shown_panel(&dir, std::slice::from_ref(&net));
        panel.set_active(Some(active(None)));
        let _ = panel.update(Message::Pressed(0), &Recorder::default());
        assert!(panel.pending.is_some());

        let mut edited = net.clone();
        edited.buttons[0].label = "Interface".into();
        outside_bars(&dir).save(&edited).expect("outside save");

        assert!(tick_until(&mut panel, |p| {
            p.bars
                .first()
                .is_some_and(|bar| bar.buttons[0].label == "Interface")
        }));
        assert_eq!(panel.bars.len(), 1, "replaced, not added");
        assert!(panel.pending.is_some(), "the prompt is still open");
    }

    #[test]
    fn a_bar_deleted_by_another_process_goes_and_the_shown_one_falls_back() {
        let dir = tempfile::tempdir().expect("tempdir");
        let lab = bar("Lab", &[("Ping", send("ping"))]);
        let ops = bar("Ops", &[("Up", send("up"))]);
        let mut panel = shown_panel(&dir, &[lab.clone(), ops.clone()]);
        panel.assignments.default_bar = Some(lab.id);
        assert_eq!(panel.shown().map(|bar| bar.id), Some(lab.id));

        outside_bars(&dir).delete(lab.id).expect("outside delete");

        assert!(tick_until(&mut panel, |p| names(p) == ["Ops"]));
        assert_eq!(panel.shown().map(|bar| bar.id), Some(ops.id));
    }

    #[test]
    fn assignments_written_by_another_process_are_read_on_a_tick() {
        let dir = tempfile::tempdir().expect("tempdir");
        let lab = bar("Lab", &[("Ping", send("ping"))]);
        let ops = bar("Ops", &[("Up", send("up"))]);
        let mut first = BarAssignments::new();
        first.default_bar = Some(lab.id);
        outside_assignments(&dir).save(&first).expect("first");
        let mut panel = shown_panel(&dir, &[lab.clone(), ops.clone()]);
        assert_eq!(panel.shown().map(|bar| bar.id), Some(lab.id));

        let session = SessionId::random();
        let mut second = BarAssignments::new();
        second.default_bar = Some(ops.id);
        second.set_override(session, lab.id);
        outside_assignments(&dir).save(&second).expect("second");
        let _ = panel.update(Message::Tick, &Recorder::default());

        assert_eq!(panel.shown().map(|bar| bar.id), Some(ops.id));
        panel.set_active(Some(active(Some(session))));
        assert_eq!(panel.shown().map(|bar| bar.id), Some(lab.id));
    }

    #[test]
    fn the_panels_own_assignment_save_is_not_read_back() {
        let dir = tempfile::tempdir().expect("tempdir");
        let lab = bar("Lab", &[("Ping", send("ping"))]);
        let mut panel = shown_panel(&dir, std::slice::from_ref(&lab));
        let _ = panel.update(Message::MakeDefault, &Recorder::default());
        assert_eq!(panel.assignments.default_bar, Some(lab.id));

        // A reload would bring the saved default back over this in-memory change.
        panel.assignments.default_bar = None;
        let _ = panel.update(Message::Tick, &Recorder::default());

        assert_eq!(panel.assignments.default_bar, None);
    }

    #[test]
    fn an_unreadable_bar_file_keeps_the_copy_in_memory_and_is_reported_once() {
        let dir = tempfile::tempdir().expect("tempdir");
        let lab = bar("Lab", &[("Ping", send("ping"))]);
        let mut panel = shown_panel(&dir, std::slice::from_ref(&lab));
        let outside = outside_bars(&dir);
        let mut renamed = lab.clone();
        renamed.name = "Lab v2".into();
        outside.save(&renamed).expect("outside save");
        assert!(tick_until(&mut panel, |p| names(p) == ["Lab v2"]));
        assert_eq!(panel.notice, None);

        // The first version is now the newest backup, which a plain load would fall back to.
        AtomicWriter::write(
            &outside.dir().join(format!("{}.toml", lab.id.0)),
            b"not = [valid",
        )
        .expect("corrupt");

        assert!(tick_until(&mut panel, |p| p.notice.is_some()));
        assert_eq!(names(&panel), ["Lab v2"]);
        assert_read_problem(panel.notice.as_deref());
        let _ = panel.update(Message::DismissNotice, &Recorder::default());
        for _ in 0..10 {
            std::thread::sleep(FAST_POLL);
            let _ = panel.update(Message::Tick, &Recorder::default());
        }
        assert_eq!(panel.notice, None, "reported once");
        assert_eq!(names(&panel), ["Lab v2"]);
    }

    #[test]
    fn an_unreadable_assignments_file_keeps_the_assignments_in_memory() {
        let dir = tempfile::tempdir().expect("tempdir");
        let lab = bar("Lab", &[("Ping", send("ping"))]);
        let mut panel = shown_panel(&dir, std::slice::from_ref(&lab));
        let _ = panel.update(Message::MakeDefault, &Recorder::default());

        std::fs::write(
            dir.path().join(BarAssignments::FILE_NAME),
            "not = [valid, at all",
        )
        .expect("corrupt");
        let _ = panel.update(Message::Tick, &Recorder::default());

        assert!(panel.notice.is_some());
        assert_eq!(panel.assignments.default_bar, Some(lab.id));
    }

    fn assert_read_problem(notice: Option<&str>) {
        let notice = notice.expect("a notice");
        assert!(notice.contains("could not be read"), "{notice}");
        assert!(!notice.contains("saved"), "{notice}");
    }

    #[test]
    fn a_bar_store_that_cannot_open_says_it_could_not_be_read() {
        let dir = tempfile::tempdir().expect("tempdir");
        let blocker = dir.path().join("not-a-dir");
        std::fs::write(&blocker, b"").expect("blocker");
        let mut panel = ButtonBarPanel::default();

        panel.open_polling(dir.path(), &blocker, VaultSlot::default(), FAST_POLL);

        assert_read_problem(panel.notice.as_deref());
    }

    #[test]
    fn an_unreadable_bar_file_at_open_is_counted_as_a_read_problem() {
        let dir = tempfile::tempdir().expect("tempdir");
        let lab = bar("Lab", &[("Ping", send("ping"))]);
        let outside = outside_bars(&dir);
        outside.save(&lab).expect("save bar");
        AtomicWriter::write(
            &outside.dir().join(format!("{}.toml", lab.id.0)),
            b"not = [valid",
        )
        .expect("corrupt");
        let mut panel = ButtonBarPanel::default();

        panel.open_polling(dir.path(), dir.path(), VaultSlot::default(), FAST_POLL);

        assert_read_problem(panel.notice.as_deref());
        assert!(
            panel
                .notice
                .as_deref()
                .is_some_and(|n| n.contains("1 file(s)"))
        );
    }

    #[test]
    fn a_corrupt_then_valid_bar_file_leaves_no_stale_notice() {
        let dir = tempfile::tempdir().expect("tempdir");
        let lab = bar("Lab", &[("Ping", send("ping"))]);
        let mut panel = shown_panel(&dir, std::slice::from_ref(&lab));
        let outside = outside_bars(&dir);
        AtomicWriter::write(
            &outside.dir().join(format!("{}.toml", lab.id.0)),
            b"not = [valid",
        )
        .expect("corrupt");
        assert!(tick_until(&mut panel, |p| p.notice.is_some()));
        assert_read_problem(panel.notice.as_deref());

        let mut renamed = lab.clone();
        renamed.name = "Lab v2".into();
        outside.save(&renamed).expect("valid again");

        assert!(tick_until(&mut panel, |p| {
            names(p) == ["Lab v2"] && p.notice.is_none()
        }));
    }

    #[test]
    fn a_clean_poll_does_not_clear_a_notice_that_replaced_the_unreadable_one() {
        let dir = tempfile::tempdir().expect("tempdir");
        let lab = bar("Lab", &[("Ping", send("ping"))]);
        let mut panel = shown_panel(&dir, std::slice::from_ref(&lab));
        let outside = outside_bars(&dir);
        AtomicWriter::write(
            &outside.dir().join(format!("{}.toml", lab.id.0)),
            b"not = [valid",
        )
        .expect("corrupt");
        assert!(tick_until(&mut panel, |p| p.notice.is_some()));
        panel.notice = Some(strings::BUTTON_BARS_EXPORTED.to_owned());

        let mut renamed = lab.clone();
        renamed.name = "Lab v2".into();
        outside.save(&renamed).expect("valid again");

        assert!(tick_until(&mut panel, |p| names(p) == ["Lab v2"]));
        assert_eq!(panel.notice.as_deref(), Some(strings::BUTTON_BARS_EXPORTED));
    }

    #[test]
    fn a_failed_save_keeps_the_saved_wording() {
        let panel = ButtonBarPanel::default();

        let error = panel
            .save_bar(&bar("Lab", &[]))
            .expect_err("no store is open");

        assert!(error.contains("could not be saved"), "{error}");
    }

    /// Creates a bar called `name` and makes it the default through the profile editors dialog,
    /// as a user does after "Edit bars...", and closes the dialog.
    fn create_default_bar_in_the_dialog(dir: &tempfile::TempDir, name: &str) {
        use crate::dialogs::profile_editors::shell::ShellMessage;
        use crate::dialogs::profile_editors::{self as editors, ProfileEditors, ProfileType};

        let mut dialog = ProfileEditors::default();
        dialog.set_data_dir(dir.path());
        let _ = dialog.update(editors::Message::Open(ProfileType::ButtonBar));
        for message in [
            ShellMessage::New,
            ShellMessage::Name(name.to_owned()),
            ShellMessage::Save,
            ShellMessage::ToggleDefault,
        ] {
            let _ = dialog.update(editors::Message::ButtonBar(message));
        }
        let _ = dialog.update(editors::Message::Close);
        assert!(!dialog.is_open(), "closed");
    }

    #[test]
    fn a_bar_created_in_the_editor_shows_after_a_reload_and_is_not_read_back_as_external() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut panel = shown_panel(&dir, &[]);
        assert!(panel.shown().is_none());

        create_default_bar_in_the_dialog(&dir, "Ops");
        let _ = panel.update(Message::Reload, &Recorder::default());

        assert_eq!(names(&panel), ["Ops"]);
        assert_eq!(panel.shown().map(|bar| bar.name.as_str()), Some("Ops"));
        assert_eq!(
            panel.assignments.default_bar,
            panel.shown().map(|bar| bar.id)
        );
        assert_eq!(panel.notice, None);

        // The assignments the dialog wrote were taken as read: a tick does not read them again
        // over this in-memory change, and the watcher finding the new bar file reports nothing.
        panel.assignments.default_bar = None;
        for _ in 0..10 {
            std::thread::sleep(FAST_POLL);
            let _ = panel.update(Message::Tick, &Recorder::default());
        }
        assert_eq!(panel.assignments.default_bar, None);
        assert_eq!(names(&panel), ["Ops"]);
        assert_eq!(panel.notice, None);
    }

    #[test]
    fn the_buttons_edited_in_the_dialog_show_after_a_reload_without_an_external_edit_notice() {
        use std::sync::Arc;

        use iced::widget::text_editor::{Action, Edit as TextEdit};

        use crate::dialogs::profile_editors::button_bar::Edit;
        use crate::dialogs::profile_editors::shell::ShellMessage;
        use crate::dialogs::profile_editors::{self as editors, ProfileEditors, ProfileType};
        use crate::panels::send_text::EditAction;

        let dir = tempfile::tempdir().expect("tempdir");
        let mut panel = shown_panel(&dir, &[]);
        let mut dialog = ProfileEditors::default();
        dialog.set_data_dir(dir.path());
        let _ = dialog.update(editors::Message::Open(ProfileType::ButtonBar));
        for message in [
            ShellMessage::New,
            ShellMessage::Name("Ops".to_owned()),
            ShellMessage::Edit(Edit::AddButton),
            ShellMessage::Edit(Edit::Label(0, "Version".to_owned())),
            ShellMessage::Edit(Edit::TextAction(
                0,
                EditAction(Action::Edit(TextEdit::Paste(Arc::new(
                    "show version\\r".to_owned(),
                )))),
            )),
            ShellMessage::Save,
            ShellMessage::ToggleDefault,
        ] {
            let _ = dialog.update(editors::Message::ButtonBar(message));
        }
        let _ = dialog.update(editors::Message::Close);

        let _ = panel.update(Message::Reload, &Recorder::default());
        for _ in 0..10 {
            std::thread::sleep(FAST_POLL);
            let _ = panel.update(Message::Tick, &Recorder::default());
        }

        let shown = panel.shown().expect("the bar is shown");
        assert_eq!(shown.buttons.len(), 1);
        assert_eq!(shown.buttons[0].label, "Version");
        assert_eq!(panel.notice, None, "its own save is not an external edit");
    }

    #[test]
    fn a_reload_drops_the_bar_the_editor_deleted_and_the_default_it_cleared() {
        let dir = tempfile::tempdir().expect("tempdir");
        let lab = bar("Lab", &[("Ping", send("ping"))]);
        let mut panel = shown_panel(&dir, std::slice::from_ref(&lab));
        let _ = panel.update(Message::MakeDefault, &Recorder::default());
        outside_bars(&dir).delete(lab.id).expect("delete");
        let mut cleared = BarAssignments::new();
        cleared.default_bar = None;
        outside_assignments(&dir).save(&cleared).expect("clear");

        let _ = panel.update(Message::Reload, &Recorder::default());

        assert!(panel.bars.is_empty());
        assert_eq!(panel.assignments.default_bar, None);
        assert!(panel.shown().is_none());
    }

    #[test]
    fn only_a_shown_panel_with_open_stores_ticks() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut panel = ButtonBarPanel::default();
        let _ = PanelHost::<crate::app::Message>::visibility_changed(&mut panel, true);
        assert_eq!(panel.subscription().units(), 0, "no stores");

        panel.open(dir.path(), dir.path(), VaultSlot::default());
        assert_eq!(panel.subscription().units(), 1, "shown");

        let _ = PanelHost::<crate::app::Message>::visibility_changed(&mut panel, false);
        assert_eq!(panel.subscription().units(), 0, "hidden");
    }

    /// A focused tab of `focus`, connected or not.
    fn focused(focus: FocusKind, connected: bool) -> ActiveSession {
        ActiveSession {
            focus,
            connected,
            ..active(None)
        }
    }

    fn script(name: &str) -> ButtonAction {
        ButtonAction::RunScriptHook(ScriptHookId(name.into()))
    }

    /// The needs of scripts that act on their tab (`bound.lua` may reach a local shell,
    /// `typing.lua` may not), on any tab (`any.lua`) or on none (`free.lua`).
    fn needs() -> Arc<TabNeeds> {
        use crate::automation::tab_needs::ScriptTabNeeds as Needs;
        Arc::new(TabNeeds::from_needs([
            ("bound.lua".to_owned(), Needs::Bound { local: true }),
            ("typing.lua".to_owned(), Needs::Bound { local: false }),
            ("any.lua".to_owned(), Needs::Any),
            ("free.lua".to_owned(), Needs::None),
        ]))
    }

    /// A panel whose bar has a string button and one button per script of [`needs`], plus
    /// `unknown.lua`, whose needs are not known; `focus` is the focused tab.
    fn gated_panel(dir: &tempfile::TempDir, focus: Option<ActiveSession>) -> ButtonBarPanel {
        let scripts = [
            "bound.lua",
            "typing.lua",
            "any.lua",
            "free.lua",
            "unknown.lua",
        ];
        let mut buttons = vec![("Ping", send("ping"))];
        buttons.extend(scripts.map(|name| (name, script(name))));
        let mut panel = panel_with(dir, vec![bar("Gated", &buttons)]);
        panel.set_tab_needs(needs());
        panel.set_active(focus);
        panel
    }

    /// The buttons of the shown bar that do not act now, with why, by label.
    fn refused(panel: &ButtonBarPanel) -> Vec<(String, Reason)> {
        let gate = panel.gate();
        panel
            .shown()
            .expect("a bar")
            .buttons
            .iter()
            .filter_map(|button| Some((button.label.clone(), gate.check(&button.action).err()?)))
            .collect()
    }

    fn refusal(label: &str, reason: Reason) -> (String, Reason) {
        (label.to_owned(), reason)
    }

    /// The labels of the buttons that can be pressed, in the order the bar shows them.
    fn enabled_labels(panel: &ButtonBarPanel) -> Vec<String> {
        let bar = panel.shown().expect("a bar");
        presses(iced::widget::row(panel.button_items(bar)).into())
            .iter()
            .map(|press| {
                let index: usize = press
                    .trim_start_matches("Pressed(")
                    .trim_end_matches(')')
                    .parse()
                    .expect("a button index");
                bar.buttons[index].label.clone()
            })
            .collect()
    }

    #[test]
    fn a_connected_rdp_tab_takes_text_but_greys_out_tab_bound_scripts() {
        let dir = tempfile::tempdir().expect("tempdir");
        let panel = gated_panel(&dir, Some(focused(FocusKind::Rdp, true)));

        assert_eq!(
            refused(&panel),
            [
                refusal("bound.lua", Reason::Rdp),
                refusal("typing.lua", Reason::Rdp),
            ]
        );
        assert_eq!(
            enabled_labels(&panel),
            ["Ping", "any.lua", "free.lua", "unknown.lua"],
            "text, and scripts that need no tab, any tab or have unknown needs stay enabled"
        );
    }

    #[test]
    fn an_rdp_tab_that_is_not_connected_refuses_text_with_that_reason() {
        let dir = tempfile::tempdir().expect("tempdir");
        let panel = gated_panel(&dir, Some(focused(FocusKind::Rdp, false)));

        assert_eq!(
            refused(&panel),
            [
                refusal("Ping", Reason::NotConnected),
                refusal("bound.lua", Reason::Rdp),
                refusal("typing.lua", Reason::Rdp),
            ]
        );
    }

    #[test]
    fn a_file_manager_tab_greys_out_the_same_buttons_with_its_own_reason() {
        let dir = tempfile::tempdir().expect("tempdir");
        let panel = gated_panel(&dir, Some(focused(FocusKind::Files, false)));

        assert_eq!(
            refused(&panel),
            [
                refusal("Ping", Reason::Files),
                refusal("bound.lua", Reason::Files),
                refusal("typing.lua", Reason::Files),
            ]
        );
    }

    #[test]
    fn a_connected_terminal_or_vnc_tab_enables_every_button() {
        let dir = tempfile::tempdir().expect("tempdir");
        for focus in [FocusKind::Terminal, FocusKind::Vnc] {
            let panel = gated_panel(&dir, Some(focused(focus, true)));
            assert_eq!(refused(&panel), [], "{focus:?}");
            assert_eq!(enabled_labels(&panel).len(), 6, "{focus:?}");
        }
    }

    #[test]
    fn a_local_shell_refuses_only_the_scripts_without_the_local_scope() {
        let dir = tempfile::tempdir().expect("tempdir");
        let panel = gated_panel(&dir, Some(focused(FocusKind::LocalShell, true)));

        assert_eq!(refused(&panel), [refusal("typing.lua", Reason::LocalShell)]);
        assert_eq!(
            enabled_labels(&panel),
            ["Ping", "bound.lua", "any.lua", "free.lua", "unknown.lua"],
            "text and scripts with the scope reach a local shell"
        );
    }

    #[test]
    fn a_tab_that_is_not_connected_refuses_text_and_bound_scripts() {
        let dir = tempfile::tempdir().expect("tempdir");
        let panel = gated_panel(&dir, Some(focused(FocusKind::Terminal, false)));

        assert_eq!(
            refused(&panel),
            [
                refusal("Ping", Reason::NotConnected),
                refusal("bound.lua", Reason::NotConnected),
                refusal("typing.lua", Reason::NotConnected),
            ]
        );
    }

    #[test]
    fn with_no_tab_open_text_and_bound_scripts_are_refused() {
        let dir = tempfile::tempdir().expect("tempdir");
        let panel = gated_panel(&dir, None);

        assert_eq!(
            refused(&panel),
            [
                refusal("Ping", Reason::NoTab),
                refusal("bound.lua", Reason::NoTab),
                refusal("typing.lua", Reason::NoTab),
            ]
        );
    }

    #[test]
    fn a_script_whose_needs_are_unknown_is_never_refused() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut panel = gated_panel(&dir, Some(focused(FocusKind::Rdp, false)));
        panel.set_tab_needs(Arc::default());

        assert_eq!(refused(&panel), [refusal("Ping", Reason::NotConnected)]);
    }

    #[test]
    fn a_click_on_a_refused_button_says_why_and_does_nothing() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut panel = gated_panel(&dir, Some(focused(FocusKind::Rdp, false)));
        let hooks = RecordingHooks::default();
        panel.set_hooks(Box::new(hooks.clone()));
        let sink = Recorder::default();

        let _ = panel.update(Message::Pressed(0), &sink);
        assert_eq!(
            panel.notice.as_deref(),
            Some(strings::button_bars_refusal(Reason::NotConnected))
        );
        let _ = panel.update(Message::Pressed(1), &sink);
        assert_eq!(
            panel.notice.as_deref(),
            Some(strings::button_bars_refusal(Reason::Rdp))
        );

        assert!(sink.written().is_empty());
        assert!(hooks.0.borrow().is_empty(), "the script did not start");
        assert!(!panel.take_acted());
    }

    #[test]
    fn a_script_button_runs_bound_to_the_focused_tab_even_when_it_is_a_remote_display() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut panel = gated_panel(&dir, Some(focused(FocusKind::Rdp, false)));
        let hooks = RecordingHooks::default();
        panel.set_hooks(Box::new(hooks.clone()));

        let _ = panel.update(Message::Pressed(4), &Recorder::default());

        assert_eq!(
            *hooks.1.borrow(),
            [(false, Some(HookTab(TabId::test(1).get())))],
            "the RDP tab the user looks at, not a hidden terminal"
        );
    }

    #[test]
    fn invoke_refuses_what_the_tab_cannot_take_with_the_reason() {
        let dir = tempfile::tempdir().expect("tempdir");
        let gated = bar(
            "Gated",
            &[("Ping", send("ping")), ("Bound", script("bound.lua"))],
        );
        let gated_id = gated.id;
        let mut panel = panel_with(&dir, vec![gated]);
        panel.set_tab_needs(needs());
        let hooks = RecordingHooks::default();
        panel.set_hooks(Box::new(hooks.clone()));
        let desktop = ActiveSession {
            tab: TabId::test(4),
            ..focused(FocusKind::Rdp, false)
        };
        let sink = Recorder::with_sessions(vec![active(None), desktop]);

        let mut invoke = |tab, index| {
            panel
                .invoke(tab, gated_id, index, None, &VaultAccess::none(), &sink)
                .err()
        };

        assert_eq!(
            invoke(TabId::test(4), 0),
            Some(InvokeError::Refused(Reason::NotConnected))
        );
        assert_eq!(
            invoke(TabId::test(4), 1),
            Some(InvokeError::Refused(Reason::Rdp))
        );
        assert_eq!(
            invoke(TabId::test(1), 1),
            None,
            "a connected terminal runs it"
        );
        assert!(sink.written().is_empty());
        assert_eq!(hooks.0.borrow().len(), 1);
    }

    #[test]
    fn the_scripts_of_every_bar_are_listed_once_for_the_needs_lookup() {
        let dir = tempfile::tempdir().expect("tempdir");
        let first = bar("A", &[("Go", send("go")), ("One", script("b.lua"))]);
        let second = bar("B", &[("Two", script("a.lua")), ("Again", script("b.lua"))]);
        let panel = panel_with(&dir, vec![first, second]);

        assert_eq!(panel.hook_names(), ["a.lua", "b.lua"]);
    }

    /// A panel whose "Send to" is a group of the saved session of `member` and of a file manager
    /// tab called `desk`, with `member` open.
    fn mixed_group_panel(dir: &tempfile::TempDir, member: &ActiveSession) -> ButtonBarPanel {
        let rdp_session = SessionId::random();
        let mut panel = group_panel(
            dir,
            vec![bar("Net", &[("Go", send("go"))])],
            std::slice::from_ref(member),
            &[member.session.expect("saved"), rdp_session],
        );
        panel.set_no_text(vec![NoTextTab {
            title: "desk".into(),
            session: rdp_session,
        }]);
        panel
    }

    #[test]
    fn a_group_with_one_file_manager_and_one_ssh_member_enables_text_and_names_the_skipped_member()
    {
        let dir = tempfile::tempdir().expect("tempdir");
        let ssh = member(2, "sw2", SessionId::random(), true);
        let mut panel = mixed_group_panel(&dir, &ssh);
        panel.set_active(Some(focused(FocusKind::Rdp, false)));
        let sink = Recorder::with_sessions(vec![ssh]);

        assert_eq!(
            refused(&panel),
            [],
            "the group has a member that takes text"
        );
        let _ = panel.update(Message::Pressed(0), &sink);

        assert_eq!(sink.written_to(TabId::test(2)), b"go");
        assert_eq!(
            panel.notice.as_deref(),
            Some("Sent to 1 session; takes no text: desk")
        );
    }

    #[test]
    fn a_group_whose_open_tabs_take_no_text_greys_out_text_with_its_own_reason() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ssh = member(2, "sw2", SessionId::random(), true);
        let mut panel = mixed_group_panel(&dir, &ssh);
        panel.set_open(OpenTabs::default());

        assert_eq!(refused(&panel), [refusal("Go", Reason::GroupTakesNoText)]);
        panel.set_no_text(Vec::new());
        assert_eq!(refused(&panel), [refusal("Go", Reason::GroupNotOpen)]);
    }

    /// A panel over `linked`'s vault with one button that sends `credential`'s password.
    fn linked_panel(
        dir: &tempfile::TempDir,
        linked: &crate::session_lock::link_fixture::LinkedVault,
        credential: CredentialRef,
    ) -> ButtonBarPanel {
        let mut panel = ButtonBarPanel::default();
        panel.open(dir.path(), dir.path(), linked.slot());
        let bar = bar(
            "ops",
            &[("Pass", send(&format!("{{vault:{}}}\r", credential.0)))],
        );
        panel.save_bar(&bar).expect("save bar");
        panel.bars.push(bar);
        panel.sort_bars();
        panel.set_active(Some(active(None)));
        panel
    }

    #[tokio::test]
    async fn a_linked_password_is_read_off_the_ui_thread_before_its_chunk_is_written() {
        use iced::futures::StreamExt as _;

        let linked = crate::session_lock::link_fixture::LinkedVault::new(None, PASSWORD);
        let elsewhere = linked.fetches_elsewhere();
        let dir = tempfile::tempdir().expect("tempdir");
        let mut panel = linked_panel(&dir, &linked, linked.link);
        let sink = Recorder::default();

        let reading = panel.update(Message::Pressed(0), &sink);

        assert_eq!(
            linked.fake.fetches(),
            0,
            "the click returned before the source was read"
        );
        assert!(
            sink.written().is_empty(),
            "nothing is written before the password"
        );
        let stream = iced_runtime::task::into_stream(reading).expect("a task");
        let fetched: Vec<Message> = stream
            .filter_map(|action| async move {
                match action {
                    iced_runtime::Action::Output(message) => Some(message),
                    _ => None,
                }
            })
            .collect()
            .await;
        assert_eq!(linked.fake.fetches(), 1);
        assert!(
            elsewhere.load(Ordering::SeqCst),
            "fetched off the calling thread"
        );
        assert!(matches!(fetched.as_slice(), [Message::Fetched(_)]));
        for message in fetched {
            let _ = panel.update(message, &sink);
        }
        assert_eq!(sink.written(), format!("{PASSWORD}\r").into_bytes());
        assert_eq!(linked.fake.fetches(), 1, "read once");
        assert_eq!(panel.notice, None);
    }

    #[test]
    fn a_link_to_a_blocked_source_names_the_policy_and_writes_nothing() {
        let linked = crate::session_lock::link_fixture::LinkedVault::new(None, PASSWORD);
        let blocked = linked.blocked_link();
        let dir = tempfile::tempdir().expect("tempdir");
        let mut panel = linked_panel(&dir, &linked, blocked);
        let sink = Recorder::default();

        let _ = panel.update(Message::Pressed(0), &sink);

        assert!(sink.written().is_empty());
        assert_eq!(
            panel.notice.as_deref(),
            Some(strings::CREDENTIAL_SOURCE_BLOCKED)
        );
        assert_eq!(linked.fake.fetches(), 0);
    }
}
