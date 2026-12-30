//! The credential vault's lifecycle in the app: opening it at start, unlocking it (the
//! `dialogs::vault_unlock` dialog), and locking it by hand, after an idle time and on resume.
//!
//! # Start
//!
//! [`VaultAtStart::open`] opens `{data_dir}/vault` when a vault exists there. A vault whose
//! interactive key slot is keyring-backed is unlocked through the OS keyring without asking; a
//! password vault stays locked and the unlock dialog opens with the window. A vault that cannot
//! be opened (unreadable, from a newer version) is reported and the app runs without one;
//! nothing is ever deleted.
//!
//! # Unlock on demand
//!
//! A connection that needs a stored credential while the vault is locked asks to unlock it
//! first: SSH asks through [`UnlockHub`] when it reads the credential (at connect, reconnect or
//! on a jump host), and an RDP or VNC session's connect from the session tree, a reconnect of
//! its tab and the restore of a saved layout wait for the dialog ([`SessionLock::defer`]). One
//! dialog answers every waiting connection; Skip lets them go on without the vault, so they ask
//! for the password, and for a minute after a
//! Skip no connection asks again. A connection started by a script or the local API never asks
//! (`ConnectSpec::unattended`): it goes on as if the user had skipped. Only the dialog's
//! Unlock press unlocks the vault. The dialog does not start on Unlock when a connection opened
//! it, so a stray Enter cannot unlock a keyring vault.
//!
//! # Creating and managing
//!
//! Without a vault the toolbar offers "Create vault" (`dialogs::vault_setup`); the new vault is
//! adopted unlocked. Connections, button bars and scripts hold the app's [`VaultSlot`] and look
//! the vault up each time they read a credential, so they, the session editor's picker and the
//! credential manager all use the new vault at once; open connections keep what they signed in
//! with. While the vault is unlocked the toolbar offers the
//! credential manager (`dialogs::vault_manager`, in a window of its own); opened from the
//! session editor while the vault is locked, the manager asks for the unlock first. Any lock
//! closes the manager (and the app its window) and wipes what was typed in it.
//!
//! # Idle lock
//!
//! [`Vault::touch`] runs on keyboard, mouse and touch input in any window, at most once a
//! second ([`SessionLock::subscription`]), and the periodic tick locks the vault once the user
//! has been idle for the configured time (`vault_idle_lock_minutes`). Both use the monotonic
//! clock. Nothing else counts as activity: vault reads by connections, scripts, button bars or
//! the automation API never touch it, so automated fetches cannot keep the vault unlocked.
//!
//! # Locking on screen lock and suspend
//!
//! `Instant` does not advance during suspend on Linux, so the periodic tick adds the time the
//! machine was suspended to the idle time. That locks after the resume at the earliest. iced 0.14
//! and winit 0.30 expose no suspend, resume or session-lock event on desktop
//! (winit's `Suspended`/`Resumed` are mobile app lifecycle events and iced does not forward
//! them), so `os_session` asks the OS itself where it can. A reported screen lock or suspend
//! locks the vault while `lock_vault_on_screen_lock` is on ([`SessionLock::on_session_event`]).
//!
//! On every platform, and as the only check where the OS reports nothing, the module also
//! detects a *resume*: a periodic tick that arrives much later than scheduled, on either the
//! monotonic or the wall clock, means the process was frozen (in practice, suspended).
//! [`ResumeDetector`] reports that and the vault locks while the same setting is on.
//!
//! # Locking while the vault is busy
//!
//! An unlock and a rotation hold the vault for seconds, and a lock never waits for that. Every
//! lock therefore first asks through a
//! [`LockRequest`](transitus_vault::LockRequest), which makes the vault answer as locked to every
//! reader at once, and then locks the vault if it is free. Otherwise the work locks it when it is
//! done ([`HeldVault`]), or the next tick does. An unlock that a lock was asked for meanwhile
//! fails, a vault created meanwhile is adopted locked, and a rotation runs to its end first,
//! since stopping half way needs a repair.
//!
//! A password change holds the vault only to read the key slot and to write it, so the vault
//! locks at once while the keys are derived. The change still finishes, on a copy of the data
//! key that is wiped when the derivation ends. Until the slot is written the old password opens
//! the vault again. What the change came to is a notice when the credential manager is closed by
//! then ([`SessionLock::take_notice`]).
//!
//! A rotation also keeps the UI thread off the vault where nobody asked for a secret: until it
//! ends, [`SessionLock::credential_names`] answers with the ids listed before it and a closed
//! credential manager does not open again. Reads the user asks for (an RDP or VNC connect, a
//! button with a vault value, a script's Properties window) still wait for it.
//!
//! # What locking clears
//!
//! [`Vault::lock`] drops (and zeroizes) the data key and locks every external credential
//! source. The app keeps no decrypted entry: every reader decrypts one entry when it needs it
//! and drops it after use. Connections that are already open keep running with what they
//! signed in with.
//!
//! # External credential sources
//!
//! The sources of `credential-sources.toml` the policy allows are attached to the vault when it
//! is attached and again at each unlock ([`ExternalSources::sync`]). A credential that links to
//! a locked source unlocks it from its vault entry when it has one; otherwise SSH and file
//! sessions ask through `SourceUnlockHub`, and an RDP or VNC connect waits for the source
//! unlock dialog first ([`SessionLock::defer_sources`]). Skip works as for the vault, with a
//! cool-down per source. Every source call runs off the UI thread.

use std::cell::{Cell, OnceCell, RefCell};
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, TryLockError};
use std::time::{Duration, Instant, SystemTime};

use iced::widget::row;
use iced::{Element, Subscription, Task, event, keyboard, mouse, time, touch, window};
use tokio::sync::{mpsc, oneshot};
use transitus_core::logging::Secret;
use transitus_core::model::{CredentialRef, ProtocolConfig, Session, SessionId};
use transitus_core::profiles::protocol::{TagCredentials, TaggedCredential};
use transitus_core::settings::EffectiveSettings;
use transitus_core::storage::TypedStore;
use transitus_core::sync::MutexExt;
use transitus_script::host::ScriptIdentities;
use transitus_vault::{
    KeyringKek, LockMark, LockRequest, MasterPasswordKek, SourceId, SourceUnlock, VAULT_FILE, Vault,
};
use uuid::Uuid;

use crate::dialogs::home::DialogOwner;
use crate::dialogs::source_unlock::{self, Asked, SourceUnlockDialog};
use crate::dialogs::vault_manager::{self, Sources, VaultManager};
use crate::dialogs::vault_setup::{self, Chosen, CreateAttempt, Keks, SetupFailure, VaultSetup};
use crate::dialogs::vault_unlock::{self, Failure, Opened, Request, UnlockMethod, VaultUnlock};
use crate::os_session::{SessionEvent, SessionEvents};
use crate::remote_profiles::ProfileInputs;
use crate::widgets::field_filter::FieldFilter;
use crate::widgets::icon::Icon;
use crate::workspace::TabId;
use crate::{layout, strings, style};

mod held;
#[cfg(test)]
pub(crate) mod link_fixture;
mod slot;
mod sources;

pub use held::HeldVault;
pub use slot::VaultSlot;
pub use sources::{ExternalSources, Reader, SourcePolicy, is_source_blocked, locked_source};

/// How often the app checks for a resume and for the idle time.
pub const TICK_INTERVAL: Duration = Duration::from_secs(2);

/// A tick arriving more than this after the previous one counts as a resume. Well above
/// [`TICK_INTERVAL`] so a busy UI thread does not trip it, well below any real suspend.
const RESUME_GAP: Duration = Duration::from_secs(15);

/// How long [`UnlockHub`] refuses to ask again after the user skipped a request.
pub(crate) const SKIP_COOLDOWN: Duration = Duration::from_secs(60);

/// User input counts towards the idle time at most this often.
const INPUT_INTERVAL: Duration = Duration::from_secs(1);

/// Backups kept by the session store (only read here and by the credential manager).
pub const STORE_BACKUPS: usize = 5;

/// The toolbar button's id.
pub const TOOLBAR_ID: &str = "vault-toolbar";

/// Decides whether the time between two ticks is long enough to mean the machine was suspended.
#[derive(Debug)]
pub struct ResumeDetector {
    last_monotonic: Instant,
    last_wall: SystemTime,
}

impl ResumeDetector {
    pub fn new(monotonic: Instant, wall: SystemTime) -> Self {
        Self {
            last_monotonic: monotonic,
            last_wall: wall,
        }
    }

    /// Records a tick and returns, when a resume happened since the previous one, the time the
    /// monotonic clock missed (zero where it counts suspend time). Uses the larger of the two
    /// clock deltas: the monotonic clock misses suspend time on Linux, the wall clock misses
    /// nothing but can be stepped, and a backwards step counts as no time.
    pub fn observe(&mut self, monotonic: Instant, wall: SystemTime) -> Option<Duration> {
        let monotonic_gap = monotonic.saturating_duration_since(self.last_monotonic);
        let wall_gap = wall
            .duration_since(self.last_wall)
            .unwrap_or(Duration::ZERO);
        self.last_monotonic = monotonic;
        self.last_wall = wall;
        (monotonic_gap.max(wall_gap) > RESUME_GAP).then(|| wall_gap.saturating_sub(monotonic_gap))
    }
}

/// Whether the app has a vault and whether it is unlocked; what the toolbar shows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VaultState {
    Missing,
    /// There is a vault, but it could not be opened.
    Unopened,
    Locked,
    Unlocked,
}

/// Messages of the session-lock module.
#[derive(Debug, Clone, Copy)]
pub enum Message {
    /// Periodic check, sent every [`TICK_INTERVAL`].
    Tick,
    /// Keyboard, mouse or touch input in some window (at most one per [`INPUT_INTERVAL`]).
    Activity,
    /// The toolbar's Lock vault button.
    Lock,
    /// The toolbar's "Vault: locked" button.
    OpenUnlock,
    /// A connection asked through [`UnlockHub`].
    Requested,
    /// The toolbar's "Create vault" button.
    Create,
    /// The toolbar's "Vault: cannot be opened" button.
    Unopened,
    /// The toolbar's "Credentials" button.
    Manage,
    /// The OS reported a screen lock or a suspend.
    SessionEvent(SessionEvent),
    /// A credential reader asked through `SourceUnlockHub` to unlock this source.
    SourceRequested(SourceId),
}

/// A vault entry as pickers and the credential manager show it: its id and, while the vault is
/// unlocked, its label and username. Both are made safe to draw (control characters and
/// characters that reorder text are dropped) and `Debug` never prints them, so they stay out
/// of logs.
#[derive(Clone, PartialEq, Eq)]
pub struct CredentialName {
    pub id: CredentialRef,
    label: Option<String>,
    username: Option<String>,
    /// The session tags the entry is applied by; also known while the vault is locked again
    /// after an unlock, from the vault's memory of it.
    tags: Vec<String>,
    /// The external source of a link entry.
    source: Option<LinkedSource>,
}

/// The source a link entry reads its secret from, and its kind while the source is attached.
#[derive(Clone, Copy, PartialEq, Eq)]
struct LinkedSource {
    id: SourceId,
    kind: Option<transitus_vault::SourceKind>,
}

impl fmt::Debug for CredentialName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CredentialName")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

impl CredentialName {
    pub fn new(id: CredentialRef, label: Option<String>) -> Self {
        Self {
            id,
            label: Self::cleaned(label),
            username: None,
            tags: Vec::new(),
            source: None,
        }
    }

    pub fn with_username(mut self, username: Option<String>) -> Self {
        self.username = Self::cleaned(username);
        self
    }

    pub fn with_tags(mut self, tags: Vec<String>) -> Self {
        self.tags = tags;
        self
    }

    /// Marks the entry as a link to `source`, whose kind is `kind` while it is attached.
    pub fn with_source(
        mut self,
        source: SourceId,
        kind: Option<transitus_vault::SourceKind>,
    ) -> Self {
        self.source = Some(LinkedSource { id: source, kind });
        self
    }

    /// Every entry of `vault`, sorted for display: with its label, username and tags while the
    /// vault is unlocked (decrypting those only, never a secret), the id and the tags the vault
    /// remembers from its last unlock while it is locked.
    pub fn list(vault: &Vault) -> transitus_vault::Result<Vec<Self>> {
        let mut names: Vec<Self> = if vault.is_unlocked() {
            vault
                .list_summaries()?
                .into_iter()
                .map(|summary| {
                    let name = Self::new(summary.id, summary.label)
                        .with_username(summary.username)
                        .with_tags(summary.tags);
                    match summary.source {
                        Some(source) => name.with_source(
                            source,
                            vault.sources().get(source).map(|handle| handle.kind()),
                        ),
                        None => name,
                    }
                })
                .collect()
        } else {
            let tagged = vault.tag_credentials()?;
            vault
                .list_entries()?
                .into_iter()
                .map(|id| {
                    let tags = tagged
                        .iter()
                        .find(|credential| credential.id == id)
                        .map(|credential| credential.tags.clone())
                        .unwrap_or_default();
                    Self::new(id, None).with_tags(tags)
                })
                .collect()
        };
        names.sort_by_cached_key(|name| name.display().to_lowercase());
        Ok(names)
    }

    /// The tagged entries of `names`, as the session editor resolves a draft's unset credential
    /// by its tags. Labels are what the names show.
    pub fn tag_credentials(names: &[Self]) -> TagCredentials {
        TagCredentials::known(
            names
                .iter()
                .map(|name| TaggedCredential {
                    id: name.id,
                    label: name.label.clone(),
                    tags: name.tags.clone(),
                })
                .collect(),
        )
    }

    pub fn label(&self) -> Option<&str> {
        self.label.as_deref()
    }

    /// The session tags the entry is applied by.
    pub fn tags(&self) -> &[String] {
        &self.tags
    }

    /// The username, made safe to draw.
    pub fn username(&self) -> Option<&str> {
        self.username.as_deref()
    }

    /// The source a link entry reads its secret from; `None` for an entry with its own secret
    /// and while the vault is locked.
    pub fn source(&self) -> Option<SourceId> {
        self.source.map(|source| source.id)
    }

    /// The badge naming the source of a link entry.
    pub fn badge(&self) -> Option<&'static str> {
        self.source.map(|source| strings::source_badge(source.kind))
    }

    /// Whether `filter` admits the entry: the words may be spread over its label (or short id),
    /// username, tags and source badge. The secret is never looked at.
    pub fn matches(&self, filter: &FieldFilter) -> bool {
        let name = self
            .label
            .clone()
            .unwrap_or_else(|| strings::credential_label(self.id));
        let mut texts = vec![name.as_str()];
        texts.extend(self.username.as_deref());
        texts.extend(self.tags.iter().map(String::as_str));
        texts.extend(self.badge());
        filter.admits_any(&texts)
    }

    /// The label, or the short id when there is none (or the vault is locked), followed by
    /// the username when there is one, and the source badge of a link entry.
    pub fn display(&self) -> String {
        let name = self
            .label
            .clone()
            .unwrap_or_else(|| strings::credential_label(self.id));
        let named = match &self.username {
            Some(username) => strings::credential_with_username(&name, username),
            None => name,
        };
        match self.badge() {
            Some(badge) => strings::credential_with_source(&named, badge),
            None => named,
        }
    }

    fn cleaned(text: Option<String>) -> Option<String> {
        text.map(|text| Self::drawable(&text))
            .filter(|text| !text.is_empty())
    }

    fn drawable(label: &str) -> String {
        let kept: String = label
            .chars()
            .filter(|&c| !c.is_control() && !Self::reorders(c))
            .collect();
        kept.trim().to_owned()
    }

    /// Characters that change how the text around them is ordered or joined.
    fn reorders(c: char) -> bool {
        matches!(
            c,
            '\u{061c}'
                | '\u{200b}'..='\u{200f}'
                | '\u{202a}'..='\u{202e}'
                | '\u{2060}'..='\u{2064}'
                | '\u{2066}'..='\u{2069}'
                | '\u{feff}'
        )
    }
}

/// What opening the credential manager shows first ([`SessionLock::open_manager`]).
pub enum ManagerOpening {
    Manager(Task<vault_manager::Message>),
    /// The vault is locked: the unlock dialog, and the manager once it unlocked.
    Unlock(Task<vault_unlock::Message>),
    /// There is no vault: the dialog that creates one.
    Setup(Task<vault_setup::Message>),
    /// Only a notice, no window: why the vault could not be opened, or that its data key is
    /// being rotated.
    Notice(String),
}

/// Where the vault lives and where the places that can use its entries are stored.
struct Dirs {
    vault: PathBuf,
    sources: Sources,
}

/// The vault the app starts with. See the module docs.
#[derive(Default)]
pub struct VaultAtStart {
    pub vault: Option<Vault>,
    /// Why an existing vault could not be opened, for the user.
    pub problem: Option<String>,
}

impl VaultAtStart {
    /// Opens the vault in `dir` if there is one, unlocking a keyring vault through the OS keyring.
    pub fn open(dir: &Path) -> Self {
        Self::open_with(dir, KeyringKek::new)
    }

    fn open_with(dir: &Path, keyring: impl FnOnce(Uuid) -> KeyringKek) -> Self {
        // Anything there is a vault to report, also one that cannot be looked at.
        if matches!(dir.join(VAULT_FILE).try_exists(), Ok(false)) {
            return Self::default();
        }
        let mut vault = match Vault::open(dir) {
            Ok(vault) => vault,
            Err(err) => {
                tracing::warn!(error = %err, "the vault could not be opened");
                return Self {
                    vault: None,
                    problem: Some(err.to_string()),
                };
            }
        };
        if UnlockMethod::of(&vault) == UnlockMethod::Keyring {
            let kek = keyring(vault.id());
            if let Err(err) = vault.unlock(&kek) {
                tracing::warn!(error = %err, "the vault could not be unlocked through the keyring");
            }
        }
        Self {
            vault: Some(vault),
            problem: None,
        }
    }
}

/// How connection tasks ask the UI to unlock the vault: one dialog answers every task waiting
/// at the time. Cheap to clone.
///
/// After the user skips a request, asks are refused for [`SKIP_COOLDOWN`] so a script or an
/// automatic reconnect loop cannot bring the dialog back right after each Skip. Only the
/// dialog's Unlock unlocks the vault; a refused ask just reports `false`.
#[derive(Clone)]
pub struct UnlockHub {
    notify: mpsc::UnboundedSender<()>,
    waiting: Arc<Mutex<Vec<oneshot::Sender<bool>>>>,
    /// When a request was last skipped, on the monotonic clock.
    skipped: Arc<Mutex<Option<Instant>>>,
}

impl std::fmt::Debug for UnlockHub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("UnlockHub")
    }
}

impl UnlockHub {
    pub(crate) fn new() -> (Self, mpsc::UnboundedReceiver<()>) {
        let (notify, rx) = mpsc::unbounded_channel();
        (
            Self {
                notify,
                waiting: Arc::default(),
                skipped: Arc::default(),
            },
            rx,
        )
    }

    fn waiting(&self) -> MutexGuard<'_, Vec<oneshot::Sender<bool>>> {
        self.waiting.lock_recover()
    }

    fn skipped(&self) -> MutexGuard<'_, Option<Instant>> {
        self.skipped.lock_recover()
    }

    /// Asks the user to unlock the vault and waits: `true` once it is unlocked, `false` when
    /// the user skipped, skipped a moment ago or nobody can answer.
    pub async fn ask(&self) -> bool {
        self.ask_at(Instant::now()).await
    }

    async fn ask_at(&self, now: Instant) -> bool {
        let cooling_down = self
            .skipped()
            .is_some_and(|at| now.saturating_duration_since(at) < SKIP_COOLDOWN);
        if cooling_down {
            return false;
        }
        let (answer, answered) = oneshot::channel();
        self.waiting().push(answer);
        if self.notify.send(()).is_err() {
            return false;
        }
        answered.await.unwrap_or(false)
    }

    /// Whether a task still waits (tasks that gave up are dropped).
    fn has_waiting(&self) -> bool {
        let mut waiting = self.waiting();
        waiting.retain(|answer| !answer.is_closed());
        !waiting.is_empty()
    }

    fn answer(&self, unlocked: bool) {
        self.answer_at(unlocked, Instant::now());
    }

    /// Answers every waiting task. A refusal that left someone waiting starts the cool-down;
    /// an unlock ends it.
    pub(crate) fn answer_at(&self, unlocked: bool, now: Instant) {
        let waiting = std::mem::take(&mut *self.waiting());
        if unlocked {
            *self.skipped() = None;
        } else if !waiting.is_empty() {
            *self.skipped() = Some(now);
        }
        for answer in waiting {
            let _ = answer.send(unlocked);
        }
    }
}

/// One unlock attempt, run off the UI thread.
pub struct UnlockAttempt {
    vault: Arc<Mutex<Vault>>,
    /// `None`: through the OS keyring.
    password: Option<Secret<String>>,
    min_time: Duration,
    /// The locks asked for before the user pressed Unlock. A later one ends the attempt locked.
    mark: LockMark,
}

impl UnlockAttempt {
    /// Unlocks, taking at least `min_time` whatever the outcome. The password is wiped when the
    /// key derivation is done.
    pub fn run(self) -> Result<(), Failure> {
        self.run_with(std::thread::sleep)
    }

    /// [`Self::run`] with the wait for the minimum time done by `pause`. The vault is held for the
    /// whole key derivation, so a reader on the UI thread (an RDP or VNC credential read) waits
    /// for it. The vault is free again by the wait, so the toolbar, the idle check and other
    /// readers are not held up by it.
    fn run_with(self, pause: impl FnOnce(Duration)) -> Result<(), Failure> {
        let started = Instant::now();
        let Self {
            vault,
            password,
            min_time,
            mark,
        } = self;
        let typed = password.is_some();
        let request;
        let result = {
            let mut vault = HeldVault::of(&vault);
            request = vault.lock_request();
            // Before the key derivation, so that a wrong password cannot leave the vault open.
            if request.pending() {
                vault.lock();
            }
            let result = match password {
                Some(password) => {
                    MasterPasswordKek::new(password).and_then(|kek| vault.unlock(&kek))
                }
                None => {
                    let kek = KeyringKek::new(vault.id());
                    vault.unlock(&kek)
                }
            };
            // Also a request that is settled already: this attempt opened the vault after it.
            if request.asked_since(mark) {
                vault.lock();
            }
            result
        };
        let result = result.map_err(|err| {
            tracing::info!(error = %err, "the vault was not unlocked");
            Failure::of(&err, typed)
        });
        pause(min_time.saturating_sub(started.elapsed()));
        if result.is_ok() && request.asked_since(mark) {
            return Err(Failure::Other(
                strings::VAULT_UNLOCK_LOCKED_AGAIN.to_owned(),
            ));
        }
        result
    }
}

/// Lets one input event per [`INPUT_INTERVAL`] through.
struct InputThrottle {
    last: Mutex<Option<Instant>>,
}

impl InputThrottle {
    const fn new() -> Self {
        Self {
            last: Mutex::new(None),
        }
    }

    fn admit(&self, now: Instant) -> bool {
        let mut last = self.last.lock_recover();
        let due = last.is_none_or(|last| now.saturating_duration_since(last) >= INPUT_INTERVAL);
        if due {
            *last = Some(now);
        }
        due
    }
}

static INPUT: InputThrottle = InputThrottle::new();

/// Input a person makes; window, redraw and timer events are not.
fn is_user_input(event: &iced::Event) -> bool {
    matches!(
        event,
        iced::Event::Keyboard(keyboard::Event::KeyPressed { .. })
            | iced::Event::Mouse(
                mouse::Event::ButtonPressed(_)
                    | mouse::Event::WheelScrolled { .. }
                    | mouse::Event::CursorMoved { .. }
            )
            | iced::Event::Touch(touch::Event::FingerPressed { .. })
    )
}

fn user_input(event: iced::Event, _status: event::Status, _window: window::Id) -> Option<Message> {
    (is_user_input(&event) && INPUT.admit(Instant::now())).then_some(Message::Activity)
}

/// The vault's credentials for a picker, read when asked (see
/// [`SessionLock::credential_reader`]).
#[derive(Clone)]
pub struct CredentialReader {
    vault: Option<Arc<Mutex<Vault>>>,
    unopened: bool,
}

impl CredentialReader {
    /// The credentials as [`CredentialName::list`] sorts them; empty without a vault. Listing
    /// an unlocked vault decrypts every entry's label, and an unlock attempt holding the vault
    /// makes this wait for it.
    pub fn read(&self) -> Vec<CredentialName> {
        let Some(vault) = &self.vault else {
            return Vec::new();
        };
        CredentialName::list(&vault.lock_recover()).unwrap_or_else(|err| {
            tracing::warn!(error = %err, "the vault's credentials could not be listed");
            Vec::new()
        })
    }

    /// Whether there is nothing to read because the vault could not be opened.
    pub fn is_unopened(&self) -> bool {
        self.unopened
    }
}

/// The vault unless an unlock attempt holds it right now.
fn try_guard(vault: &Mutex<Vault>) -> Option<MutexGuard<'_, Vault>> {
    match vault.try_lock() {
        Ok(vault) => Some(vault),
        Err(TryLockError::Poisoned(poisoned)) => Some(poisoned.into_inner()),
        Err(TryLockError::WouldBlock) => None,
    }
}

/// A connect that waits for the unlock dialog and goes on when it closes, unlocked or not.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Deferred {
    /// Connect a saved session.
    Connect(SessionId),
    /// Reconnect an RDP tab from its bar or the tab menu.
    RdpReconnect(TabId),
    /// Retry an RDP tab from its failure body.
    RdpRetry(TabId),
    /// Reconnect a VNC tab from the tab menu.
    VncReconnect(TabId),
    /// Connect the RDP and VNC tabs of a layout restored into a window.
    Restore(window::Id),
    /// Connect the one-time connect the app holds under this number.
    OneTime(u64),
}

/// Owns the vault handle and its unlock dialog. The handle is shared with the session
/// integration and the other credential readers, which read through it.
pub struct SessionLock {
    vault: VaultSlot,
    method: UnlockMethod,
    /// Read from the vault after every change; the view never waits for the vault's lock.
    state: VaultState,
    /// The vault was busy when its state was to be read: read it on the next tick.
    state_unread: bool,
    /// Shared with the vault: asks for a lock while something holds it.
    lock_request: LockRequest,
    /// The locks asked for before the unlock attempt the dialog runs.
    attempt_mark: LockMark,
    /// Time the machine was suspended that is not counted as idle time yet.
    suspended: Duration,
    /// A data key rotation holds the vault until its `Rotated` message arrives.
    rotating: bool,
    /// The ids and tags of the last listing, for a listing while the vault is busy.
    listed: RefCell<Vec<CredentialName>>,
    /// A listing came from `listed`; see [`SessionLock::take_unlisted`].
    unlisted: Cell<bool>,
    /// What a password change or a rotation came to that the credential manager was not open for;
    /// taken by [`SessionLock::take_notice`].
    notice: Option<String>,
    /// Why the vault found at start could not be opened.
    unopened_problem: Option<String>,
    detector: ResumeDetector,
    /// A tick saw a resume that nobody asked about yet.
    resumed: bool,
    idle: Option<Duration>,
    /// A screen lock the OS reports locks the vault.
    lock_on_screen_lock: bool,
    dialog: VaultUnlock,
    hub: UnlockHub,
    hub_rx: Option<mpsc::UnboundedReceiver<()>>,
    /// What waits for the dialog to close.
    deferred: Vec<Deferred>,
    /// Unknown until [`SessionLock::set_dirs`]; nothing can be created without them.
    dirs: Option<Dirs>,
    setup: VaultSetup,
    keks: Keks,
    manager: VaultManager,
    /// The manager was asked for while the vault was locked: open it once the unlock dialog
    /// closes with the vault unlocked.
    manager_pending: bool,
    /// The same sources the vault slot carries.
    sources: ExternalSources,
    source_rx: Option<mpsc::UnboundedReceiver<SourceId>>,
    source_dialog: SourceUnlockDialog,
    /// What waits for the source unlock dialog to close.
    source_deferred: Vec<Deferred>,
    /// What waited for the source unlock dialog when a vault lock closed it; taken by
    /// [`SessionLock::take_released`].
    released: Vec<Deferred>,
    /// Where the source configuration and the application data are; unknown until
    /// [`SessionLock::configure_sources`].
    source_dirs: Option<(PathBuf, PathBuf)>,
    source_policy: SourcePolicy,
    /// A source the credential manager asked to unlock with the dialog; taken by
    /// [`SessionLock::manager_source_unlock`].
    source_unlock_asked: Option<SourceId>,
    /// The vault was busy when the source configuration was to be applied after an unlock:
    /// apply it on the next tick.
    sources_unread: bool,
}

impl SessionLock {
    /// The lock over what was found at start. A vault that could not be opened is not taken for
    /// no vault ([`VaultSlot::is_unopened`]).
    pub fn at_start(found: VaultAtStart) -> Self {
        let mut lock = Self::new(found.vault);
        if found.problem.is_some() {
            lock.vault.mark_unopened();
            lock.refresh_state();
        }
        lock.unopened_problem = found.problem;
        lock
    }

    pub fn new(mut vault: Option<Vault>) -> Self {
        let lock_request = LockRequest::default();
        if let Some(vault) = &mut vault {
            vault.share_lock_request(lock_request.clone());
        }
        let method = vault
            .as_ref()
            .map_or(UnlockMethod::Unavailable, UnlockMethod::of);
        let (hub, hub_rx) = UnlockHub::new();
        let (sources, source_rx) = ExternalSources::new();
        let mut lock = Self {
            vault: VaultSlot::with_sources(
                vault.map(|vault| Arc::new(Mutex::new(vault))),
                sources.clone(),
            ),
            method,
            state: VaultState::Missing,
            state_unread: false,
            attempt_mark: lock_request.mark(),
            lock_request,
            suspended: Duration::ZERO,
            rotating: false,
            listed: RefCell::default(),
            unlisted: Cell::new(false),
            notice: None,
            unopened_problem: None,
            detector: ResumeDetector::new(Instant::now(), SystemTime::now()),
            resumed: false,
            idle: None,
            lock_on_screen_lock: false,
            dialog: VaultUnlock::default(),
            hub,
            hub_rx: Some(hub_rx),
            deferred: Vec::new(),
            dirs: None,
            setup: VaultSetup::default(),
            keks: Keks::default(),
            manager: VaultManager::default(),
            manager_pending: false,
            sources,
            source_rx: Some(source_rx),
            source_dialog: SourceUnlockDialog::default(),
            source_deferred: Vec::new(),
            released: Vec::new(),
            source_dirs: None,
            source_policy: SourcePolicy::default(),
            source_unlock_asked: None,
            sources_unread: false,
        };
        lock.refresh_state();
        lock
    }

    /// Where the source configuration (`config_dir`) and isolated `bw` data (`data_dir`) are,
    /// and what the policy allows; attaches the configured sources to the vault.
    pub fn configure_sources(&mut self, config_dir: &Path, data_dir: &Path, policy: SourcePolicy) {
        self.source_dirs = Some((config_dir.to_owned(), data_dir.to_owned()));
        self.source_policy = policy;
        self.reload_sources();
        self.share_sources();
    }

    /// Applies a changed policy to the attached sources: a newly forbidden kind is detached.
    pub fn set_source_policy(&mut self, policy: SourcePolicy) {
        if self.source_policy != policy {
            self.source_policy = policy;
            self.reload_sources();
            self.share_sources();
        }
    }

    /// Gives the credential manager's Sources tab the configuration folder, the sources and
    /// the policy.
    fn share_sources(&mut self) {
        let env =
            self.source_dirs
                .as_ref()
                .map(|(config_dir, data_dir)| vault_manager::SourcesEnv {
                    config_dir: config_dir.clone(),
                    data_dir: data_dir.clone(),
                    external: self.sources.clone(),
                    policy: self.source_policy.clone(),
                });
        self.manager.set_sources(env);
    }

    /// Reads the sources' states again for the credential manager's Sources tab.
    fn refresh_manager_sources(&mut self) {
        if let Some(vault) = self.vault.get() {
            self.manager.refresh_sources(&vault.lock_recover());
        }
    }

    /// Reads `credential-sources.toml` again and attaches what it names; the credential
    /// manager calls this after it saved the file. Unchanged sources stay unlocked.
    pub fn reload_sources(&mut self) {
        if let Some(vault) = self.vault.get() {
            self.sync_sources(&mut vault.lock_recover());
        }
    }

    /// [`Self::reload_sources`] when an unlock left it to do and nothing holds the vault.
    fn reload_unread_sources(&mut self) {
        if self.sources_unread
            && let Some(vault) = self.vault.get()
            && let Some(mut vault) = try_guard(&vault)
        {
            self.sync_sources(&mut vault);
            self.sources_unread = false;
        }
    }

    fn sync_sources(&self, vault: &mut Vault) {
        if let Some((config_dir, data_dir)) = &self.source_dirs {
            let config = ExternalSources::load_config(config_dir);
            self.sources
                .sync(vault, &config, &self.source_policy, data_dir);
        }
    }

    /// The app's external credential sources (configuration, hub), shared with the vault slot.
    pub fn sources(&self) -> &ExternalSources {
        &self.sources
    }

    /// Where a new vault is created (`vault_dir`) and where the settings (`config_dir`), the
    /// sessions and button bars (`data_dir`) and the scripts (`library_root`) the credential
    /// manager checks for uses of an entry are.
    pub fn set_dirs(
        &mut self,
        config_dir: &Path,
        data_dir: &Path,
        library_root: PathBuf,
        vault_dir: PathBuf,
    ) {
        self.dirs = Some(Dirs {
            vault: vault_dir,
            sources: Sources::new(config_dir, data_dir).with_library_root(library_root),
        });
    }

    /// Why the vault could not be opened, for the user; `None` unless that is so.
    pub fn unopened_notice(&self) -> Option<String> {
        let problem = self.unopened_problem.as_deref()?;
        self.vault
            .is_unopened()
            .then(|| strings::vault_open_failed(problem))
    }

    /// Opens the "Create vault" dialog while there is no vault.
    pub fn open_setup(&mut self) -> Task<vault_setup::Message> {
        match &self.dirs {
            Some(dirs) if self.state == VaultState::Missing => {
                self.setup.open(vault_setup::holds_a_vault(&dirs.vault))
            }
            _ => Task::none(),
        }
    }

    /// Hands a message to the "Create vault" dialog; adopts the vault it created.
    pub fn setup_update(&mut self, message: vault_setup::Message) -> Task<vault_setup::Message> {
        let (task, request) = self.setup.update(message);
        match request {
            Some(vault_setup::Request::Create(chosen)) => Task::batch([task, self.create(chosen)]),
            Some(vault_setup::Request::Created(vault)) => {
                self.adopt(vault.into_shared());
                task
            }
            Some(vault_setup::Request::Closed) | None => task,
        }
    }

    /// The creation the dialog asked for; `None` without a vault folder.
    fn creation(&self, chosen: Chosen) -> Option<CreateAttempt> {
        self.dirs.as_ref().map(|dirs| CreateAttempt {
            dir: dirs.vault.clone(),
            chosen,
            keks: self.keks.clone(),
            request: self.lock_request.clone(),
        })
    }

    /// Runs a creation on a blocking thread (the key derivation takes a while).
    fn create(&self, chosen: Chosen) -> Task<vault_setup::Message> {
        let Some(attempt) = self.creation(chosen) else {
            return Task::done(vault_setup::Message::Finished(Err(SetupFailure::Other(
                strings::VAULT_UNLOCK_NO_VAULT.to_owned(),
            ))));
        };
        // There is no vault a request from before, such as one during a failed creation, is for.
        self.lock_request.settle(self.lock_request.mark());
        Task::perform(
            async move {
                tokio::task::spawn_blocking(move || attempt.run())
                    .await
                    .unwrap_or_else(|_| {
                        Err(SetupFailure::Other(
                            strings::VAULT_SETUP_INTERRUPTED.to_owned(),
                        ))
                    })
            },
            vault_setup::Message::Finished,
        )
    }

    /// Takes a vault created while the app runs. Only when there was none.
    fn adopt(&mut self, vault: Arc<Mutex<Vault>>) {
        let method = {
            let mut vault = vault.lock_recover();
            vault.share_lock_request(self.lock_request.clone());
            UnlockMethod::of(&vault)
        };
        if !self.vault.fill(vault) {
            return;
        }
        self.method = method;
        self.refresh_state();
        tracing::info!("a new vault is in use");
    }

    /// Opens the credential manager: at once while the vault is unlocked, after the unlock
    /// dialog while it is locked, and the "Create vault" dialog without a vault. A vault that
    /// could not be opened only says why. A closed manager does not open during a rotation.
    pub fn open_manager(&mut self) -> ManagerOpening {
        match self.state {
            VaultState::Unlocked if self.rotating && !self.manager.is_open() => {
                ManagerOpening::Notice(strings::VAULT_MANAGER_ROTATING.to_owned())
            }
            VaultState::Unlocked => ManagerOpening::Manager(self.open_manager_now()),
            VaultState::Locked => {
                self.manager_pending = true;
                ManagerOpening::Unlock(self.dialog.open(self.method, Opened::ByUser))
            }
            VaultState::Unopened => {
                ManagerOpening::Notice(self.unopened_notice().unwrap_or_default())
            }
            VaultState::Missing => ManagerOpening::Setup(self.open_setup()),
        }
    }

    fn open_manager_now(&mut self) -> Task<vault_manager::Message> {
        let Some(vault) = self.vault.get() else {
            return Task::none();
        };
        let opening = self.manager.open(&vault);
        // The session and profile files are read off the UI thread; the tags input suggests
        // them once they arrive.
        let tags = self
            .dirs
            .as_ref()
            .map(|dirs| dirs.sources.clone())
            .map_or_else(Task::none, |sources| {
                Task::perform(
                    async move {
                        tokio::task::spawn_blocking(move || sources.known_tags())
                            .await
                            .unwrap_or_default()
                    },
                    vault_manager::Message::KnownTags,
                )
            });
        Task::batch([opening, tags])
    }

    /// Whether the manager waited for the unlock dialog, which closed with the vault unlocked;
    /// the caller then opens it with [`SessionLock::open_manager`]. Ask after every unlock
    /// dialog message.
    pub fn manager_after_unlock(&mut self) -> bool {
        if self.dialog.is_open() {
            return false;
        }
        std::mem::take(&mut self.manager_pending) && self.state == VaultState::Unlocked
    }

    pub fn is_manager_open(&self) -> bool {
        self.manager.is_open()
    }

    /// How many credential manager forms hold something typed that is not saved.
    pub fn manager_dirty_count(&self) -> usize {
        self.manager.dirty_count()
    }

    /// Hands a message to the credential manager.
    pub fn manager_update(
        &mut self,
        message: vault_manager::Message,
    ) -> Task<vault_manager::Message> {
        if matches!(message, vault_manager::Message::Rotated(_)) {
            self.rotating = false;
        }
        let Some(vault) = self.vault.get() else {
            message.wipe();
            return Task::none();
        };
        // The window was closed while the change ran: nobody would learn that it ended.
        let ended_unseen = matches!(
            message,
            vault_manager::Message::PasswordChanged(..) | vault_manager::Message::Rotated(_)
        ) && !self.manager.is_open();
        if self.state != VaultState::Unlocked || ended_unseen {
            self.settle_lock();
            let pending = matches!(message, vault_manager::Message::Rotated(Err(_)))
                && vault.lock_recover().rotation_pending().unwrap_or(false);
            if let Some(notice) = self.manager.locked(message, pending) {
                self.notice = Some(notice);
            }
            return Task::none();
        }
        let sources = self.dirs.as_ref().map(|dirs| &dirs.sources);
        let (task, request) = self.manager.update(message, &vault, sources);
        match request {
            Some(vault_manager::Request::Lock) => {
                self.lock();
                task
            }
            Some(vault_manager::Request::ChangePassword(change)) => {
                Task::batch([task, self.change_password(change, vault)])
            }
            Some(vault_manager::Request::Rotate(rotation)) => {
                Task::batch([task, self.rotate_key(rotation, vault)])
            }
            Some(vault_manager::Request::ReloadSources) => {
                self.reload_sources();
                self.refresh_manager_sources();
                task
            }
            Some(vault_manager::Request::UnlockSource(source)) => {
                Task::batch([task, self.unlock_source(source, vault)])
            }
            None => task,
        }
    }

    /// How a password change or a rotation ended that the vault was locked or the credential
    /// manager was closed during, for the user. Ask after every manager message.
    pub fn take_notice(&mut self) -> Option<String> {
        self.notice.take()
    }

    /// Starts unlocking `source` for the credential manager: from its vault entry on a
    /// blocking thread, or, when it asks for its password, with the source unlock dialog (see
    /// [`SessionLock::manager_source_unlock`]).
    fn unlock_source(
        &mut self,
        source: SourceId,
        vault: Arc<Mutex<Vault>>,
    ) -> Task<vault_manager::Message> {
        let entry = match self.sources.config(source).map(|config| config.unlock) {
            Some(transitus_core::model::SourceUnlock::VaultEntry(entry)) => entry,
            _ => {
                self.source_unlock_asked = Some(source);
                return Task::none();
            }
        };
        let Some(handle) = vault.lock_recover().sources().get(source) else {
            return Task::none();
        };
        Task::perform(
            async move {
                tokio::task::spawn_blocking(move || {
                    ExternalSources::unlock_from_entry(&vault, &handle, entry)
                        .map_err(|err| err.to_string())
                })
                .await
                .unwrap_or_else(|_| Err(strings::SOURCE_UNLOCK_INTERRUPTED.to_owned()))
            },
            move |result| vault_manager::Message::SourceUnlocked(source, result),
        )
    }

    /// Opens the source unlock dialog for a source the credential manager asked to unlock and
    /// that asks for its password; the caller runs the task. Ask after every manager message.
    pub fn manager_source_unlock(&mut self) -> Option<Task<source_unlock::Message>> {
        let source = self.source_unlock_asked.take()?;
        let asked = self.asked(source)?;
        Some(self.source_dialog.open(asked, Opened::ByUser))
    }

    /// Runs a data key rotation on a blocking thread (it re-encrypts everything and holds the
    /// vault lock until it is done).
    pub(crate) fn rotate_key(
        &mut self,
        rotation: vault_manager::Rotation,
        vault: Arc<Mutex<Vault>>,
    ) -> Task<vault_manager::Message> {
        // The vault is still free: listings during the rotation answer from this one.
        self.credential_names();
        self.rotating = true;
        let keks = self.keks.clone();
        Task::perform(
            async move {
                tokio::task::spawn_blocking(move || rotation.run(&vault, &keks))
                    .await
                    .unwrap_or(Err(vault_manager::KeyFailure::Interrupted))
            },
            vault_manager::Message::Rotated,
        )
    }

    /// Runs a master password change on a blocking thread (the key derivation takes a while; the
    /// vault is free meanwhile).
    fn change_password(
        &self,
        change: vault_manager::Change,
        vault: Arc<Mutex<Vault>>,
    ) -> Task<vault_manager::Message> {
        let keks = self.keks.clone();
        let id = change.id();
        Task::perform(
            async move {
                tokio::task::spawn_blocking(move || change.run(&vault, &keks))
                    .await
                    .unwrap_or(Err(vault_manager::KeyFailure::Interrupted))
            },
            move |result| vault_manager::Message::PasswordChanged(id, result),
        )
    }

    /// The shared vault handle for credential lookups, if a vault is attached now.
    pub fn vault(&self) -> Option<Arc<Mutex<Vault>>> {
        self.vault.get()
    }

    /// The slot that holds the vault, for holders that outlive a vault created later.
    pub fn vault_slot(&self) -> VaultSlot {
        self.vault.clone()
    }

    /// Where connections ask for an unlock. Without a vault an ask is refused at once; holders
    /// ask only after a read through [`Self::vault_slot`] found the vault locked.
    pub fn unlock_hub(&self) -> UnlockHub {
        self.hub.clone()
    }

    /// The task that delivers [`UnlockHub`] and `SourceUnlockHub` requests; start it once at
    /// boot.
    pub fn request_task(&mut self) -> Task<Message> {
        let vault = match self.hub_rx.take() {
            Some(rx) => Task::run(
                iced::futures::stream::unfold(rx, |mut rx| async move {
                    rx.recv().await.map(|()| ((), rx))
                }),
                |()| Message::Requested,
            ),
            None => Task::none(),
        };
        let sources = match self.source_rx.take() {
            Some(rx) => Task::run(
                iced::futures::stream::unfold(rx, |mut rx| async move {
                    rx.recv().await.map(|source| (source, rx))
                }),
                Message::SourceRequested,
            ),
            None => Task::none(),
        };
        Task::batch([vault, sources])
    }

    pub fn state(&self) -> VaultState {
        self.state
    }

    /// The idle time after which the vault locks, in minutes; `None` never locks on idle.
    pub fn set_idle_minutes(&mut self, minutes: Option<u32>) {
        self.idle = minutes.map(|minutes| Duration::from_secs(u64::from(minutes) * 60));
    }

    /// Whether a screen lock or a suspend (and a resume the periodic check notices) locks the
    /// vault.
    pub fn set_lock_on_screen_lock(&mut self, on: bool) {
        self.lock_on_screen_lock = on;
    }

    /// Takes every vault setting from the resolved settings, admin policy included.
    pub fn apply_settings(&mut self, effective: &EffectiveSettings) {
        self.set_idle_minutes(effective.vault_idle_lock_minutes);
        self.set_lock_on_screen_lock(effective.lock_vault_on_screen_lock);
        self.set_forbid_unattended(effective.forbid_unattended_vault_unlock);
        self.set_forbid_script_secrets(effective.forbid_script_secrets);
    }

    /// Whether the administrator forbids unattended vault unlock, for the credential manager's
    /// status row.
    pub fn set_forbid_unattended(&mut self, forbidden: bool) {
        self.manager.set_unattended_forbidden(forbidden);
    }

    /// Whether the administrator forbids scripts to use script secrets, for the credential
    /// manager's Script secrets tab.
    pub fn set_forbid_script_secrets(&mut self, forbidden: bool) {
        self.manager.set_script_secrets_forbidden(forbidden);
    }

    /// The scripts the credential manager can offer on a secret's allowed list and how it
    /// names a script file the user types.
    pub fn set_script_offers(
        &mut self,
        names: Option<Arc<[String]>>,
        identities: Option<ScriptIdentities>,
    ) {
        self.manager.set_script_offers(names, identities);
    }

    /// The window the credential manager's file dialog opens in front of.
    pub fn set_manager_window(&mut self, window: Option<window::Id>) {
        self.manager.set_window(window);
    }

    /// Whether one of the vault's modal dialogs (unlock, create, source unlock) is open. The
    /// credential manager is a window of its own, not a modal.
    pub fn is_dialog_open(&self) -> bool {
        self.dialog.is_open() || self.setup.is_open() || self.source_dialog.is_open()
    }

    /// Whether the "Create vault" dialog is open; it is drawn in the main window.
    pub fn is_setup_open(&self) -> bool {
        self.setup.is_open()
    }

    /// Who the unlock dialogs (vault, source) are for while one is open: whoever used the app
    /// last.
    pub fn unlock_owner(&self) -> Option<DialogOwner> {
        (self.dialog.is_open() || self.source_dialog.is_open()).then_some(DialogOwner::Recent)
    }

    /// Closes the credential manager without a window to show it in: the window was closed
    /// behind the app's back.
    pub fn close_manager(&mut self) {
        self.manager.discard();
    }

    /// Opens the unlock dialog at start when the vault waits for its master password.
    pub fn open_at_start(&mut self) -> Task<vault_unlock::Message> {
        if self.state == VaultState::Locked && self.method == UnlockMethod::Password {
            self.dialog.open(self.method, Opened::ByUser)
        } else {
            Task::none()
        }
    }

    pub fn update(&mut self, message: Message) -> Task<vault_unlock::Message> {
        match message {
            Message::Tick => {
                self.tick_at(Instant::now(), SystemTime::now());
            }
            Message::Activity => self.touch_at(Instant::now()),
            Message::SessionEvent(event) => {
                crate::watchdog::Heartbeat::process().pause();
                self.on_session_event(event);
            }
            Message::Lock => self.lock(),
            Message::OpenUnlock => {
                if self.state == VaultState::Locked {
                    return self.dialog.open(self.method, Opened::ByUser);
                }
            }
            Message::Requested => {
                if !self.hub.has_waiting() {
                    return Task::none();
                }
                match (self.state, self.method) {
                    (VaultState::Unlocked, _) => self.hub.answer(true),
                    (VaultState::Missing | VaultState::Unopened, _)
                    | (_, UnlockMethod::Unavailable) => {
                        self.hub.answer(false);
                    }
                    (VaultState::Locked, _) => {
                        return self.dialog.open(self.method, Opened::OnDemand);
                    }
                }
            }
            // The app opens these through `open_setup`, `open_manager` and `source_requested`:
            // their dialogs answer with their own message types.
            // The app shows the notice of `Unopened` itself.
            Message::Create | Message::Manage | Message::Unopened | Message::SourceRequested(_) => {
            }
        }
        Task::none()
    }

    /// Hands a message to the unlock dialog. Returns its task and, once it closed, the connects
    /// that waited for it, in the order they asked (to go on now, unlocked or not).
    pub fn dialog_update(
        &mut self,
        message: vault_unlock::Message,
    ) -> (Task<vault_unlock::Message>, Vec<Deferred>) {
        // A lock asked for after the attempt ended and before its answer arrived.
        let locked_again = self.lock_request.asked_since(self.attempt_mark);
        let message = match message {
            vault_unlock::Message::Finished(Ok(())) if locked_again => {
                vault_unlock::Message::Finished(Err(Failure::Other(
                    strings::VAULT_UNLOCK_LOCKED_AGAIN.to_owned(),
                )))
            }
            message => message,
        };
        let opened = matches!(message, vault_unlock::Message::Finished(Ok(())));
        let (task, request) = self.dialog.update(message);
        match request {
            None => (task, Vec::new()),
            Some(Request::Attempt { password, min_time }) => {
                self.attempt_mark = self.lock_request.mark();
                (
                    Task::batch([task, self.attempt(password, min_time)]),
                    Vec::new(),
                )
            }
            Some(Request::Closed) => {
                self.refresh_state();
                if opened && self.state_unread {
                    // A reader holds the vault already; what waited for the unlock goes on.
                    self.show_state(VaultState::Unlocked);
                }
                self.hub.answer(self.state == VaultState::Unlocked);
                (task, std::mem::take(&mut self.deferred))
            }
        }
    }

    /// Runs an unlock attempt on a blocking thread (the key derivation takes a while).
    fn attempt(
        &self,
        password: Option<Secret<String>>,
        min_time: Duration,
    ) -> Task<vault_unlock::Message> {
        let Some(vault) = self.vault.get() else {
            return Task::done(vault_unlock::Message::Finished(Err(Failure::Other(
                strings::VAULT_UNLOCK_NO_VAULT.to_owned(),
            ))));
        };
        let attempt = UnlockAttempt {
            vault,
            password,
            min_time,
            mark: self.attempt_mark,
        };
        Task::perform(
            async move {
                tokio::task::spawn_blocking(move || attempt.run())
                    .await
                    .unwrap_or_else(|_| {
                        Err(Failure::Other(strings::VAULT_UNLOCK_INTERRUPTED.to_owned()))
                    })
            },
            vault_unlock::Message::Finished,
        )
    }

    /// Opens the source unlock dialog for a `SourceUnlockHub` request about `source`. A
    /// request while the dialog shows another source waits for it to close; one for a source
    /// that cannot be unlocked now (the vault locked, the source gone) is refused.
    pub fn source_requested(&mut self, source: SourceId) -> Task<source_unlock::Message> {
        if !self.sources.hub().has_waiting(source) || self.source_dialog.is_open() {
            return Task::none();
        }
        match self.asked(source) {
            Some(asked) => self.source_dialog.open(asked, Opened::OnDemand),
            None => {
                self.sources.hub().answer(source, false);
                Task::none()
            }
        }
    }

    /// What the dialog shows for `source`; `None` while the vault is locked or the source is
    /// not attached.
    fn asked(&self, source: SourceId) -> Option<Asked> {
        if self.state != VaultState::Unlocked {
            return None;
        }
        let vault = self.vault.get()?;
        vault.lock_recover().sources().get(source)?;
        let config = self.sources.config(source);
        let name = config
            .as_ref()
            .map_or_else(|| source.to_string(), |config| config.name.clone());
        let empty_allowed = config.is_some_and(|config| {
            matches!(
                config.kind,
                transitus_core::model::SourceKind::KeePass {
                    key_file: Some(_),
                    ..
                }
            )
        });
        Some(Asked {
            source,
            name,
            empty_allowed,
        })
    }

    /// Hands a message to the source unlock dialog. Returns its task and, once it closed, the
    /// connects that waited for it, in the order they asked (to go on now, unlocked or not).
    /// The dialog then opens for the next source a reader waits for.
    pub fn source_dialog_update(
        &mut self,
        message: source_unlock::Message,
    ) -> (Task<source_unlock::Message>, Vec<Deferred>) {
        let (task, request) = self.source_dialog.update(message);
        match request {
            None => (task, Vec::new()),
            Some(source_unlock::Request::Attempt {
                source,
                secret,
                min_time,
            }) => (
                Task::batch([task, self.source_attempt(source, secret, min_time)]),
                Vec::new(),
            ),
            Some(source_unlock::Request::Closed { source }) => {
                let unlocked = self.source_unlocked(source);
                self.refresh_manager_sources();
                let deferred = std::mem::take(&mut self.source_deferred);
                self.sources.hub().answer_at(
                    source,
                    unlocked,
                    !deferred.is_empty(),
                    Instant::now(),
                );
                let next = self
                    .sources
                    .hub()
                    .next_waiting()
                    .map_or_else(Task::none, |next| self.source_requested(next));
                (Task::batch([task, next]), deferred)
            }
        }
    }

    fn source_unlocked(&self, source: SourceId) -> bool {
        self.vault.get().is_some_and(|vault| {
            vault
                .lock_recover()
                .sources()
                .get(source)
                .is_some_and(|handle| handle.state() == transitus_vault::SourceState::Unlocked)
        })
    }

    /// Runs a source unlock on a blocking thread (a KeePass key derivation or `bw unlock` takes
    /// a while), with the vault released.
    fn source_attempt(
        &self,
        source: SourceId,
        secret: SourceUnlock,
        min_time: Duration,
    ) -> Task<source_unlock::Message> {
        let handle = self
            .vault
            .get()
            .and_then(|vault| vault.lock_recover().sources().get(source));
        let Some(handle) = handle else {
            return Task::done(source_unlock::Message::Finished(Err(
                source_unlock::Failure::Other(strings::SOURCE_UNLOCK_GONE.to_owned()),
            )));
        };
        Task::perform(
            async move {
                tokio::task::spawn_blocking(move || {
                    let started = Instant::now();
                    let result = handle.unlock(secret).map_err(|err| {
                        tracing::info!(source = %handle.id(), error = %err, "the credential source was not unlocked");
                        source_unlock::Failure::of(&err)
                    });
                    std::thread::sleep(min_time.saturating_sub(started.elapsed()));
                    result
                })
                .await
                .unwrap_or_else(|_| {
                    Err(source_unlock::Failure::Other(
                        strings::SOURCE_UNLOCK_INTERRUPTED.to_owned(),
                    ))
                })
            },
            source_unlock::Message::Finished,
        )
    }

    /// Holds back `deferred` when one of the saved sessions `ids` is an RDP or VNC session whose
    /// credential (or RD Gateway credential) links to a locked source that unlocks by asking,
    /// and opens the source unlock dialog; it goes on when the dialog closes
    /// ([`SessionLock::source_dialog_update`]). `None` goes on now: the vault is not unlocked
    /// (see [`SessionLock::defer`]), no such source, or the user skipped it a moment ago. One
    /// dialog before the connect serves every tab a restore or reconnect starts, in order.
    pub fn defer_sources(
        &mut self,
        data_dir: Option<&Path>,
        ids: impl IntoIterator<Item = SessionId>,
        deferred: Deferred,
    ) -> Option<Task<source_unlock::Message>> {
        if self.state != VaultState::Unlocked {
            return None;
        }
        let vault = self.vault.get()?;
        let data_dir = data_dir?;
        let store = TypedStore::<Session>::open(data_dir, STORE_BACKUPS).ok()?;
        let inputs = ProfileInputs::with_vault(self.vault.clone());
        let profiles = OnceCell::new();
        let source = ids.into_iter().find_map(|id| {
            let session = store.load(id).ok()?.into_value();
            if !matches!(
                session.protocol,
                ProtocolConfig::Rdp(_) | ProtocolConfig::Vnc(_)
            ) {
                return None;
            }
            let profiles = profiles.get_or_init(|| inputs.load(Some(data_dir)));
            let own = inputs
                .reads_credential(profiles, &session)
                .then(|| inputs.credential(profiles, &session))
                .flatten();
            let gateway = match &profiles.materialise(&session).protocol {
                ProtocolConfig::Rdp(rdp) => rdp
                    .settings()
                    .gateway
                    .via()
                    .and_then(|gateway| gateway.credential.id()),
                _ => None,
            };
            let vault = vault.lock_recover();
            own.into_iter()
                .chain(gateway)
                .find_map(|credential| self.sources.awaits_unlock(&vault, credential))
        })?;
        self.hold_for_source(source, deferred)
    }

    /// Holds back `deferred`, a one-time connect that signs in with vault credential
    /// `credential`, when it links to a locked source that unlocks by asking, and opens the
    /// source unlock dialog, as [`SessionLock::defer_sources`] does for a saved session.
    pub fn defer_credential_source(
        &mut self,
        credential: CredentialRef,
        deferred: Deferred,
    ) -> Option<Task<source_unlock::Message>> {
        if self.state != VaultState::Unlocked {
            return None;
        }
        let vault = self.vault.get()?;
        let source = self
            .sources
            .awaits_unlock(&vault.lock_recover(), credential)?;
        self.hold_for_source(source, deferred)
    }

    fn hold_for_source(
        &mut self,
        source: SourceId,
        deferred: Deferred,
    ) -> Option<Task<source_unlock::Message>> {
        if self.source_dialog.is_open() && self.source_dialog.source() != Some(source) {
            return None;
        }
        let asked = self.asked(source)?;
        if !self.source_deferred.contains(&deferred) {
            self.source_deferred.push(deferred);
        }
        Some(self.source_dialog.open(asked, Opened::OnDemand))
    }

    /// Holds back the connect of saved session `id` ([`SessionLock::defer`]).
    #[cfg(test)]
    pub fn defer_connect(
        &mut self,
        data_dir: Option<&Path>,
        id: SessionId,
    ) -> Option<Task<vault_unlock::Message>> {
        self.defer(data_dir, [id], Deferred::Connect(id))
    }

    /// Holds back `deferred` when one of the saved sessions `ids` is an RDP or VNC session with
    /// a stored credential (its own or its protocol profile's) while the vault is locked, and
    /// opens the unlock dialog; it goes on when the dialog closes
    /// ([`SessionLock::dialog_update`]). `None` goes on now. SSH sessions ask through
    /// [`UnlockHub`] when they read the credential, and a VNC session whose inherited credential
    /// the connect withholds never reads it ([`ProfileInputs::reads_credential`]).
    pub fn defer(
        &mut self,
        data_dir: Option<&Path>,
        ids: impl IntoIterator<Item = SessionId>,
        deferred: Deferred,
    ) -> Option<Task<vault_unlock::Message>> {
        if self.state != VaultState::Locked || self.method == UnlockMethod::Unavailable {
            return None;
        }
        let data_dir = data_dir?;
        let store = TypedStore::<Session>::open(data_dir, STORE_BACKUPS).ok()?;
        // Read only when a session needs it: the credential may come from its protocol profile,
        // or from a tagged vault entry the locked vault cannot name before its first unlock.
        let inputs = ProfileInputs::with_vault(self.vault.clone());
        let profiles = OnceCell::new();
        let waits = ids.into_iter().any(|id| {
            store.load(id).is_ok_and(|loaded| {
                let session = loaded.into_value();
                matches!(
                    session.protocol,
                    ProtocolConfig::Rdp(_) | ProtocolConfig::Vnc(_)
                ) && inputs.reads_credential(
                    profiles.get_or_init(|| inputs.load(Some(data_dir))),
                    &session,
                )
            })
        });
        if !waits {
            return None;
        }
        self.hold_for_unlock(deferred)
    }

    /// Holds back `deferred`, a one-time connect to an RDP or VNC server that signs in with a
    /// vault credential, while the vault is locked, and opens the unlock dialog as
    /// [`SessionLock::defer`] does for a saved session; `None` goes on now.
    pub fn defer_credential(&mut self, deferred: Deferred) -> Option<Task<vault_unlock::Message>> {
        if self.state != VaultState::Locked || self.method == UnlockMethod::Unavailable {
            return None;
        }
        self.hold_for_unlock(deferred)
    }

    fn hold_for_unlock(&mut self, deferred: Deferred) -> Option<Task<vault_unlock::Message>> {
        if !self.deferred.contains(&deferred) {
            self.deferred.push(deferred);
        }
        Some(self.dialog.open(self.method, Opened::OnDemand))
    }

    /// One periodic check at the given times: locks on a resume while the lock on screen lock
    /// setting is on, and after the idle time, which counts the time the machine was suspended.
    /// Returns whether it locked.
    pub fn tick_at(&mut self, monotonic: Instant, wall: SystemTime) -> bool {
        let suspended = self.detector.observe(monotonic, wall);
        self.resumed |= suspended.is_some();
        if suspended.is_some() && self.lock_on_screen_lock {
            tracing::info!("resume detected, locking the vault");
            self.lock();
            return true;
        }
        if let Some(missed) = suspended
            && self.vault.is_filled()
        {
            self.suspended = self.suspended.saturating_add(missed);
        }
        self.settle_lock();
        if self.state_unread {
            self.refresh_state();
        }
        self.reload_unread_sources();
        self.check_idle_at(monotonic)
    }

    /// Whether a tick saw a resume since the last call.
    pub fn take_resumed(&mut self) -> bool {
        std::mem::take(&mut self.resumed)
    }

    /// Locks an unlocked vault, or one being unlocked or created, on a screen lock or a suspend
    /// while the lock on screen lock setting is on; with it off neither locks. Returns whether it
    /// locked.
    pub fn on_session_event(&mut self, event: SessionEvent) -> bool {
        let opening = self.dialog.is_busy() || self.setup.is_busy();
        if !self.lock_on_screen_lock || !(opening || self.state == VaultState::Unlocked) {
            return false;
        }
        tracing::info!(
            ?event,
            "the OS reported a session change, locking the vault"
        );
        self.lock();
        true
    }

    /// Locks the vault when the user has been idle for the configured time at `now`.
    pub fn check_idle_at(&mut self, now: Instant) -> bool {
        let Some(vault) = self.vault.get() else {
            return false;
        };
        // Something holds the vault: check again on the next tick.
        let Some(mut vault) = try_guard(&vault) else {
            return false;
        };
        vault.age_idle_by(std::mem::take(&mut self.suspended));
        let Some(threshold) = self.idle else {
            return false;
        };
        let locked = vault.check_idle_at(now, threshold);
        drop(vault);
        if locked {
            self.refresh_state();
        }
        locked
    }

    /// Records user input at `now` for the idle lock.
    pub fn touch_at(&mut self, now: Instant) {
        if let Some(vault) = self.vault.get()
            && let Some(mut vault) = try_guard(&vault)
        {
            vault.touch_at(now);
        }
    }

    /// The connects a vault lock released from the source unlock dialog, in the order they
    /// asked; they go on now and end with the source locked.
    pub fn take_released(&mut self) -> Vec<Deferred> {
        std::mem::take(&mut self.released)
    }

    /// Locks the vault if one is attached or being created; locking an already locked vault is
    /// a no-op. Never waits: a vault that is busy reads as locked from now on and locks when it
    /// is free (see the module docs).
    pub fn lock(&mut self) {
        if self.vault.is_filled() || self.setup.is_busy() {
            self.lock_request.ask();
        }
        self.refresh_state();
    }

    /// Locks the vault when that was asked for and nothing holds it.
    fn settle_lock(&self) {
        if self.lock_request.pending()
            && let Some(vault) = self.vault.get()
            && let Some(mut vault) = try_guard(&vault)
        {
            vault.lock();
        }
    }

    /// Locks the vault if that is due and shows its state. While something holds the vault, the
    /// shown state stays and the next tick reads it.
    fn refresh_state(&mut self) {
        self.settle_lock();
        let state = self.read_state();
        self.state_unread = state.is_none();
        if let Some(state) = state {
            self.show_state(state);
        }
    }

    /// The vault's state; `None` while something holds it and no lock is due.
    fn read_state(&self) -> Option<VaultState> {
        let Some(vault) = self.vault.get() else {
            return Some(if self.vault.is_unopened() {
                VaultState::Unopened
            } else {
                VaultState::Missing
            });
        };
        if self.lock_request.pending() {
            return Some(VaultState::Locked);
        }
        let vault = try_guard(&vault)?;
        Some(if vault.is_unlocked() {
            VaultState::Unlocked
        } else {
            VaultState::Locked
        })
    }

    /// Takes over `state`. A vault that is not unlocked closes the credential manager.
    fn show_state(&mut self, state: VaultState) {
        let was = std::mem::replace(&mut self.state, state);
        if self.state != VaultState::Unlocked {
            self.manager.discard();
            if let Some(source) = self.source_dialog.abandon() {
                // Readers waiting on the dialog return as refused instead of staying blocked.
                self.sources.hub().answer(source, false);
                self.released.append(&mut self.source_deferred);
            }
        } else if was != VaultState::Unlocked {
            // An edit of the source configuration applies at the next unlock.
            self.sources_unread = true;
            self.reload_unread_sources();
        }
    }

    /// The credentials in the vault, for pickers: with their labels while the vault is
    /// unlocked (only the labels are decrypted), ids alone while it is locked. Empty without a
    /// vault. During a rotation, and while a lock waits for work that holds the vault, these are
    /// the ids listed last.
    pub fn credential_names(&self) -> Vec<CredentialName> {
        // A rotation is not probed with a try lock: it could take the vault right after.
        if self.rotating
            || (self.lock_request.pending()
                && self
                    .vault
                    .get()
                    .is_some_and(|vault| try_guard(&vault).is_none()))
        {
            self.unlisted.set(true);
            return self.listed.borrow().clone();
        }
        let names = self.credential_reader().read();
        self.unlisted.set(false);
        *self.listed.borrow_mut() = names
            .iter()
            .map(|name| CredentialName::new(name.id, None).with_tags(name.tags.clone()))
            .collect();
        names
    }

    /// Whether [`Self::credential_names`] could not read a busy vault that can be read now, so
    /// whoever shows the names should ask again.
    pub fn take_unlisted(&self) -> bool {
        !self.rotating
            && self.unlisted.get()
            && !self.lock_request.pending()
            && self.unlisted.replace(false)
    }

    /// Reads what [`Self::credential_names`] answers on whichever thread asks, so a window
    /// can list the credentials off the UI thread.
    pub fn credential_reader(&self) -> CredentialReader {
        CredentialReader {
            vault: self.vault.get(),
            unopened: self.vault.is_unopened(),
        }
    }

    /// The periodic tick, the OS screen lock and suspend events and, while an unlocked vault
    /// can lock on idle, the user input that keeps it unlocked.
    pub fn subscription(&self) -> Subscription<Message> {
        let tick = time::every(TICK_INTERVAL).map(|_| Message::Tick);
        let os = SessionEvents::subscription().map(Message::SessionEvent);
        if self.state == VaultState::Unlocked && self.idle.is_some() {
            Subscription::batch([tick, os, event::listen_with(user_input)])
        } else {
            Subscription::batch([tick, os])
        }
    }

    /// The toolbar's vault buttons, icons named by their tooltips: "Create vault" (a shield with
    /// a plus) without a vault (once the app knows where it goes), "Vault: cannot be opened" (a
    /// warning triangle) for one that could not be opened, "Vault: locked" (a closed lock) to
    /// unlock, and "Credentials" (a key) and "Lock vault" (an open lock) while
    /// unlocked. The shape of the icon carries the state, not a color.
    pub fn toolbar(&self) -> Option<Element<'_, Message>> {
        let buttons = self.toolbar_buttons()?;
        let buttons = buttons
            .iter()
            .enumerate()
            .map(|(index, (icon, name, message))| {
                let button = layout::toolbar_icon(*icon, name, *message);
                let button = if index == 0 {
                    button.id(TOOLBAR_ID)
                } else {
                    button
                };
                button.into()
            });
        Some(row(buttons).spacing(style::SPACE_SM).into())
    }

    /// What [`Self::toolbar`] draws for the vault's state: an icon, its name and its message.
    fn toolbar_buttons(&self) -> Option<&'static [(Icon, &'static str, Message)]> {
        Some(match self.state {
            VaultState::Unopened => &[(
                Icon::TriangleAlert,
                strings::VAULT_UNOPENED_BUTTON,
                Message::Unopened,
            )],
            VaultState::Missing if self.dirs.is_some() => &[(
                Icon::ShieldPlus,
                strings::VAULT_CREATE_BUTTON,
                Message::Create,
            )],
            VaultState::Missing => return None,
            VaultState::Locked => &[(
                Icon::Lock,
                strings::VAULT_LOCKED_BUTTON,
                Message::OpenUnlock,
            )],
            VaultState::Unlocked => &[
                (
                    Icon::KeyRound,
                    strings::VAULT_MANAGE_BUTTON,
                    Message::Manage,
                ),
                (Icon::LockOpen, strings::VAULT_LOCK_BUTTON, Message::Lock),
            ],
        })
    }

    /// Draws the unlock dialog over `base` while it is open; the caller picks the window
    /// ([`Self::unlock_owner`]).
    pub fn overlay<'a, M: 'a>(
        &'a self,
        base: Element<'a, M>,
        wrap: impl Fn(vault_unlock::Message) -> M + 'a,
    ) -> Element<'a, M> {
        self.dialog.overlay(base, wrap)
    }

    /// Draws the source unlock dialog over `base` while it is open; the vault's unlock dialog
    /// goes over it ([`Self::overlay`]).
    pub fn source_overlay<'a, M: 'a>(
        &'a self,
        base: Element<'a, M>,
        wrap: impl Fn(source_unlock::Message) -> M + 'a,
    ) -> Element<'a, M> {
        self.source_dialog.overlay(base, wrap)
    }

    /// Draws the "Create vault" dialog over `base` (the main window) while it is open. The unlock
    /// dialog goes over it ([`SessionLock::overlay`]).
    pub fn overlay_main<'a, M: 'a>(
        &'a self,
        base: Element<'a, M>,
        setup: impl Fn(vault_setup::Message) -> M + 'a,
    ) -> Element<'a, M> {
        self.setup.overlay(base, setup)
    }

    /// The credential manager's content, for its own window; `None` while it is closed.
    pub fn manager_view(&self) -> Option<Element<'_, vault_manager::Message>> {
        self.manager.view()
    }

    #[cfg(test)]
    pub fn vault_is_unlocked(&self) -> bool {
        self.vault
            .get()
            .is_some_and(|vault| vault.lock_recover().is_unlocked())
    }
}

#[cfg(test)]
pub(crate) mod tests;
