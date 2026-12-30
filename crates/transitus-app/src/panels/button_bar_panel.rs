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

mod external_edits;
mod plan;
mod secrets;
mod send;
mod view;

use std::cell::Cell;
use std::collections::HashSet;
use std::iter;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use iced::futures::future::BoxFuture;
use iced::widget::tooltip::Position;
use iced::widget::{self, container, row, scrollable, space, text};
use iced::{Alignment, Element, Length, Subscription, Task, time};
use transitus_cli::EntryScripts;
use transitus_core::broadcast::{BroadcastPrefs, SendTarget};
use transitus_core::button_bar::{
    BarAssignments, BarExport, ButtonAction, Chunk, EscapedString, HookTab, NoScriptEngine,
    ScriptHooks, Segment,
};
use transitus_core::logging::Secret;
use transitus_core::model::{
    BroadcastGroup, BroadcastGroupId, ButtonBar, ButtonBarId, CredentialRef, ScriptIdentity,
    SessionId,
};
use transitus_core::storage::{
    LoadError, Loaded, SingletonStore, StoreChange, StoreWatcher, TypedStore,
};
use transitus_core::sync::MutexExt;
use transitus_core::variables::{
    DateTime, PromptAnswers, PromptSpec, ResolveError, SecretError, SecretSource, SessionContext,
    Variable, VariableResolver,
};
use transitus_script::api::{ApiError, ButtonAnswers, SecretGrant};
use transitus_vault::{EntryKind, Opened, SourceError, SourceId, VaultEntry, VaultError};
use zeroize::Zeroizing;

use self::external_edits::ExternalEdits;
pub use self::plan::{ActiveSession, GroupSend, InvokeError, SendPlan};
use self::plan::{SendError, Written};
use self::secrets::{BarUnlock, ChunkLinks, ChunkSecrets, LinkOpening, LinkReader, LockedSource};
pub use self::secrets::{EntryScriptLists, UnlockAsk, VaultSecrets};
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
    /// Where the scripts a vault entry allows are read from, for the buttons a script invokes.
    entry_scripts: Box<dyn EntryScriptLists>,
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
            entry_scripts: Box::new(VaultSlot::default()),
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
        self.entry_scripts = Box::new(secrets.vault.clone());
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
        let (mut skipped, mut newer) = (0, 0);
        for id in repo.bars.list().unwrap_or_default() {
            match repo.bars.load(id) {
                Ok(loaded) => self.bars.push(loaded.into_value()),
                Err(err @ LoadError::NewerVersion { .. }) => {
                    newer += 1;
                    tracing::warn!(error = %err, "a button bar file is from a newer version");
                }
                Err(err) => {
                    skipped += 1;
                    tracing::warn!(error = %err, "a button bar file could not be read");
                }
            }
        }
        match repo.assignments.load() {
            Ok(loaded) => self.assignments = loaded.into_value(),
            Err(LoadError::NotFound(_)) => {}
            Err(err @ LoadError::NewerVersion { .. }) => {
                newer += 1;
                tracing::warn!(error = %err, "the button bar assignments are from a newer version");
            }
            Err(err) => {
                tracing::warn!(error = %err, "the button bar assignments could not be read");
                skipped += 1;
            }
        }
        if skipped > 0 || newer > 0 {
            let unread = (skipped > 0).then(|| format!("{skipped} file(s) could not be read"));
            self.show_unreadable(strings::button_bars_left_out(unread.as_deref(), newer));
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
        let (mut unreadable, mut newer) = (0, 0);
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
                    Err(LoadError::NewerVersion { .. }) => {
                        newer += 1;
                        tracing::warn!("a changed button bar file is from a newer version");
                    }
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
                Err(LoadError::NewerVersion { .. }) => {
                    newer += 1;
                    tracing::warn!("the changed button bar assignments are from a newer version");
                }
            }
        }
        self.sort_bars();
        if unreadable > 0 || newer > 0 {
            let unread =
                (unreadable > 0).then(|| format!("{unreadable} changed file(s) could not be read"));
            self.show_unreadable(strings::button_bars_left_out(unread.as_deref(), newer));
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
            Some(_) => popup::focus_field(Self::prompt_field_id(0)),
            None => Task::none(),
        }
    }

    fn prompt_field_id(index: usize) -> widget::Id {
        widget::Id::from(format!("button-bars-prompt-{index}"))
    }

    /// Runs the button `index` of bar `bar` against `tab` for the automation API. `answers`
    /// answers the prompts of a string without asking (see [`SendPlan::scripted`]; script
    /// buttons have none). A string that types a vault entry `vault` does not allow, or whose
    /// allowed scripts do not name the script of `vault`, is refused before anything is sent or
    /// read from the vault. The task carries the part of a string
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
                let credentials = text.credentials();
                if credentials.iter().any(|id| !vault.allows(*id)) {
                    return Err(InvokeError::VaultDenied);
                }
                self.check_entry_scripts(&credentials, vault.script())?;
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

    /// Whether the app's vault could not be opened.
    fn vault_unopened(&self) -> bool {
        self.links
            .as_ref()
            .is_some_and(|links| links.vault.is_unopened())
    }

    /// Refuses a string that types an entry whose allowed scripts do not name `script`, before
    /// anything is read from the vault. A locked vault says so, as the send would.
    fn check_entry_scripts(
        &self,
        credentials: &[CredentialRef],
        script: Option<&ScriptIdentity>,
    ) -> Result<(), InvokeError> {
        for id in credentials {
            match self.entry_scripts.allowed(*id) {
                Err(VaultError::Locked) => {
                    return Err(InvokeError::Failed(
                        strings::BUTTON_BARS_VAULT_LOCKED.to_owned(),
                    ));
                }
                Err(VaultError::NotInitialized) if self.vault_unopened() => {
                    return Err(InvokeError::Failed(
                        strings::BUTTON_BARS_VAULT_UNOPENED.to_owned(),
                    ));
                }
                allowed => {
                    EntryScripts::check(script, allowed).map_err(InvokeError::EntryScripts)?
                }
            }
        }
        Ok(())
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
