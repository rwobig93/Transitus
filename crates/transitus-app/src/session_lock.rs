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
//! on a jump host), and an RDP or VNC session's connect from the session tree waits for the
//! dialog ([`SessionLock::defer_connect`]). One dialog answers every waiting connection; Skip
//! lets them go on without the vault, so they ask for the password, and for a minute after a
//! Skip no connection asks again. A connection started by a script or the local API never asks
//! (`ConnectSpec::unattended`): it goes on as if the user had skipped. Only the dialog's
//! Unlock press unlocks the vault. The dialog does not start on Unlock when a connection opened
//! it, so a stray Enter cannot unlock a keyring vault.
//!
//! # Idle lock
//!
//! [`Vault::touch`] runs on keyboard, mouse and touch input in any window, at most once a
//! second ([`SessionLock::subscription`]), and the periodic tick locks the vault once the user
//! has been idle for the configured time (`vault_idle_lock_minutes`). Both use the monotonic
//! clock. Nothing else counts as activity: vault reads by connections, scripts, button bars or
//! the automation API never touch it, so automated fetches cannot keep the vault unlocked.
//!
//! # Locking on suspend
//!
//! `Instant` does not advance during suspend on Linux, so the idle lock alone never fires after
//! a resume. iced 0.14 and winit 0.30 expose no suspend, resume or session-lock event on desktop
//! (winit's `Suspended`/`Resumed` are mobile app lifecycle events and iced does not forward
//! them). Listening for them means talking to the OS directly: `WM_POWERBROADCAST` and
//! `WM_WTSSESSION_CHANGE` on Windows (needs a hidden window or a window subclass, which is
//! `unsafe`), and logind's `PrepareForSleep` and `Lock` D-Bus signals on Linux (needs a D-Bus
//! client). Neither is wired here.
//!
//! What this module does instead is detect a *resume*: a periodic tick that arrives much later
//! than scheduled, on either the monotonic or the wall clock, means the process was frozen (in
//! practice, suspended). [`ResumeDetector`] reports that and the vault locks. Screen lock
//! without a suspend (Win+L, logind `Lock`) is not detected.
//!
//! # What locking clears
//!
//! [`Vault::lock`] drops (and zeroizes) the data key. The app keeps no decrypted entry: every
//! reader decrypts one entry when it needs it and drops it after use. Connections that are
//! already open keep running with what they signed in with.

use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, TryLockError};
use std::time::{Duration, Instant, SystemTime};

use iced::widget::{container, text};
use iced::{Element, Subscription, Task, event, keyboard, mouse, time, touch, window};
use tokio::sync::{mpsc, oneshot};
use transitus_core::logging::Secret;
use transitus_core::model::{CredentialRef, ProtocolConfig, Session, SessionId};
use transitus_core::storage::TypedStore;
use transitus_vault::{KeyringKek, MasterPasswordKek, VAULT_FILE, Vault};
use uuid::Uuid;

use crate::dialogs::vault_unlock::{self, Failure, Opened, Request, UnlockMethod, VaultUnlock};
use crate::strings;
use crate::widgets::key_button::key_button;

/// How often the app checks for a resume and for the idle time.
pub const TICK_INTERVAL: Duration = Duration::from_secs(2);

/// A tick arriving more than this after the previous one counts as a resume. Well above
/// [`TICK_INTERVAL`] so a busy UI thread does not trip it, well below any real suspend.
const RESUME_GAP: Duration = Duration::from_secs(15);

/// How long [`UnlockHub`] refuses to ask again after the user skipped a request.
const SKIP_COOLDOWN: Duration = Duration::from_secs(60);

/// User input counts towards the idle time at most this often.
const INPUT_INTERVAL: Duration = Duration::from_secs(1);

/// Backups kept by the session store (only read here).
const STORE_BACKUPS: usize = 5;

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

    /// Records a tick and returns whether a resume happened since the previous one. Uses the
    /// larger of the two clock deltas: the monotonic clock misses suspend time on Linux, the
    /// wall clock misses nothing but can be stepped, and a backwards step counts as no time.
    pub fn observe(&mut self, monotonic: Instant, wall: SystemTime) -> bool {
        let monotonic_gap = monotonic.saturating_duration_since(self.last_monotonic);
        let wall_gap = wall
            .duration_since(self.last_wall)
            .unwrap_or(Duration::ZERO);
        self.last_monotonic = monotonic;
        self.last_wall = wall;
        monotonic_gap.max(wall_gap) > RESUME_GAP
    }
}

/// Whether the app has a vault and whether it is unlocked; what the toolbar shows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VaultState {
    Missing,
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
        if !dir.join(VAULT_FILE).is_file() {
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
    fn new() -> (Self, mpsc::UnboundedReceiver<()>) {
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
        self.waiting.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn skipped(&self) -> MutexGuard<'_, Option<Instant>> {
        self.skipped.lock().unwrap_or_else(PoisonError::into_inner)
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
    fn answer_at(&self, unlocked: bool, now: Instant) {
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
}

impl UnlockAttempt {
    /// Unlocks, taking at least `min_time` whatever the outcome. The password is wiped when the
    /// key derivation is done.
    pub fn run(self) -> Result<(), Failure> {
        self.run_with(std::thread::sleep)
    }

    /// [`Self::run`] with the wait for the minimum time done by `pause`. The vault is free again
    /// by then, so the toolbar, the idle check and other readers are not held up by the wait.
    fn run_with(self, pause: impl FnOnce(Duration)) -> Result<(), Failure> {
        let started = Instant::now();
        let Self {
            vault,
            password,
            min_time,
        } = self;
        let typed = password.is_some();
        let result = {
            let mut vault = guard(&vault);
            match password {
                Some(password) => {
                    MasterPasswordKek::new(password).and_then(|kek| vault.unlock(&kek))
                }
                None => {
                    let kek = KeyringKek::new(vault.id());
                    vault.unlock(&kek)
                }
            }
        };
        let result = result.map_err(|err| {
            tracing::info!(error = %err, "the vault was not unlocked");
            Failure::of(&err, typed)
        });
        pause(min_time.saturating_sub(started.elapsed()));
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
        let mut last = self.last.lock().unwrap_or_else(PoisonError::into_inner);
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

fn guard(vault: &Mutex<Vault>) -> MutexGuard<'_, Vault> {
    vault.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The vault unless an unlock attempt holds it right now.
fn try_guard(vault: &Mutex<Vault>) -> Option<MutexGuard<'_, Vault>> {
    match vault.try_lock() {
        Ok(vault) => Some(vault),
        Err(TryLockError::Poisoned(poisoned)) => Some(poisoned.into_inner()),
        Err(TryLockError::WouldBlock) => None,
    }
}

/// Owns the vault handle and its unlock dialog. The handle is shared with the session
/// integration (5-11) and the other credential readers, which read through it.
pub struct SessionLock {
    vault: Option<Arc<Mutex<Vault>>>,
    method: UnlockMethod,
    /// Read from the vault after every change; the view never waits for the vault's lock.
    state: VaultState,
    detector: ResumeDetector,
    idle: Option<Duration>,
    dialog: VaultUnlock,
    hub: UnlockHub,
    hub_rx: Option<mpsc::UnboundedReceiver<()>>,
    /// Saved sessions whose connect waits for the dialog.
    deferred: Vec<SessionId>,
}

impl SessionLock {
    pub fn new(vault: Option<Vault>) -> Self {
        let method = vault
            .as_ref()
            .map_or(UnlockMethod::Unavailable, UnlockMethod::of);
        let (hub, hub_rx) = UnlockHub::new();
        let mut lock = Self {
            vault: vault.map(|vault| Arc::new(Mutex::new(vault))),
            method,
            state: VaultState::Missing,
            detector: ResumeDetector::new(Instant::now(), SystemTime::now()),
            idle: None,
            dialog: VaultUnlock::default(),
            hub,
            hub_rx: Some(hub_rx),
            deferred: Vec::new(),
        };
        lock.refresh_state();
        lock
    }

    /// The shared vault handle for credential lookups, if a vault is attached.
    pub fn vault(&self) -> Option<Arc<Mutex<Vault>>> {
        self.vault.clone()
    }

    /// Where connections ask for an unlock; `None` without a vault.
    pub fn unlock_hub(&self) -> Option<UnlockHub> {
        self.vault.as_ref().map(|_| self.hub.clone())
    }

    /// The task that delivers [`UnlockHub`] requests; start it once at boot.
    pub fn request_task(&mut self) -> Task<Message> {
        match self.hub_rx.take() {
            Some(rx) => Task::run(
                iced::futures::stream::unfold(rx, |mut rx| async move {
                    rx.recv().await.map(|()| ((), rx))
                }),
                |()| Message::Requested,
            ),
            None => Task::none(),
        }
    }

    #[cfg(test)]
    pub fn state(&self) -> VaultState {
        self.state
    }

    /// The idle time after which the vault locks, in minutes; `None` never locks on idle.
    pub fn set_idle_minutes(&mut self, minutes: Option<u32>) {
        self.idle = minutes.map(|minutes| Duration::from_secs(u64::from(minutes) * 60));
    }

    pub fn is_dialog_open(&self) -> bool {
        self.dialog.is_open()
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
                    (VaultState::Missing, _) | (_, UnlockMethod::Unavailable) => {
                        self.hub.answer(false);
                    }
                    (VaultState::Locked, _) => {
                        return self.dialog.open(self.method, Opened::OnDemand);
                    }
                }
            }
        }
        Task::none()
    }

    /// Hands a message to the unlock dialog. Returns its task and, once it closed, the saved
    /// sessions whose connect waited for it (to connect now, unlocked or not).
    pub fn dialog_update(
        &mut self,
        message: vault_unlock::Message,
    ) -> (Task<vault_unlock::Message>, Vec<SessionId>) {
        let (task, request) = self.dialog.update(message);
        match request {
            None => (task, Vec::new()),
            Some(Request::Attempt { password, min_time }) => (
                Task::batch([task, self.attempt(password, min_time)]),
                Vec::new(),
            ),
            Some(Request::Closed) => {
                self.refresh_state();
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
        let Some(vault) = self.vault.clone() else {
            return Task::done(vault_unlock::Message::Finished(Err(Failure::Other(
                strings::VAULT_UNLOCK_NO_VAULT.to_owned(),
            ))));
        };
        let attempt = UnlockAttempt {
            vault,
            password,
            min_time,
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

    /// Holds back the connect of saved session `id` when it is an RDP or VNC session with a
    /// stored credential while the vault is locked, and opens the unlock dialog; the connect
    /// goes on when the dialog closes ([`SessionLock::dialog_update`]). `None` connects now.
    /// SSH sessions ask through [`UnlockHub`] when they read the credential.
    pub fn defer_connect(
        &mut self,
        data_dir: Option<&Path>,
        id: SessionId,
    ) -> Option<Task<vault_unlock::Message>> {
        if self.state != VaultState::Locked || self.method == UnlockMethod::Unavailable {
            return None;
        }
        let session = TypedStore::<Session>::open(data_dir?, STORE_BACKUPS)
            .ok()?
            .load(id)
            .ok()?
            .into_value();
        let remote_display = matches!(
            session.protocol,
            ProtocolConfig::Rdp(_) | ProtocolConfig::Vnc(_)
        );
        if !remote_display || session.protocol.credential().is_none() {
            return None;
        }
        if !self.deferred.contains(&id) {
            self.deferred.push(id);
        }
        Some(self.dialog.open(self.method, Opened::OnDemand))
    }

    /// One periodic check at the given times: locks on a resume or after the idle time.
    /// Returns whether it locked.
    pub fn tick_at(&mut self, monotonic: Instant, wall: SystemTime) -> bool {
        if self.detector.observe(monotonic, wall) {
            tracing::info!("resume detected, locking the vault");
            self.lock();
            return true;
        }
        self.check_idle_at(monotonic)
    }

    /// Locks the vault when the user has been idle for the configured time at `now`.
    pub fn check_idle_at(&mut self, now: Instant) -> bool {
        let (Some(vault), Some(threshold)) = (self.vault.as_ref(), self.idle) else {
            return false;
        };
        // An unlock attempt holds the vault: check again on the next tick.
        let Some(mut vault) = try_guard(vault) else {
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
        if let Some(mut vault) = self.vault.as_deref().and_then(try_guard) {
            vault.touch_at(now);
        }
    }

    /// Locks the vault if one is attached; locking an already locked vault is a no-op.
    pub fn lock(&mut self) {
        if let Some(vault) = self.vault.as_ref() {
            guard(vault).lock();
        }
        self.refresh_state();
    }

    /// Reads the state from the vault. Only called when no unlock attempt runs, so the wait is
    /// at most one entry read.
    fn refresh_state(&mut self) {
        self.state = match self.vault.as_deref() {
            None => VaultState::Missing,
            Some(vault) if guard(vault).is_unlocked() => VaultState::Unlocked,
            Some(_) => VaultState::Locked,
        };
    }

    /// The ids of the credentials in the vault, for pickers. Only ids: the listing reads file
    /// names, decrypts nothing and works while the vault is locked. Empty without a vault.
    pub fn credential_refs(&self) -> Vec<CredentialRef> {
        let Some(vault) = self.vault.as_ref() else {
            return Vec::new();
        };
        guard(vault).list_entries().unwrap_or_else(|err| {
            tracing::warn!(error = %err, "the vault's credentials could not be listed");
            Vec::new()
        })
    }

    /// The periodic tick and, while an unlocked vault can lock on idle, the user input that
    /// keeps it unlocked.
    pub fn subscription(&self) -> Subscription<Message> {
        let tick = time::every(TICK_INTERVAL).map(|_| Message::Tick);
        if self.state == VaultState::Unlocked && self.idle.is_some() {
            Subscription::batch([tick, event::listen_with(user_input)])
        } else {
            tick
        }
    }

    /// The toolbar button: "Vault: locked" opens the dialog, "Lock vault" locks it. Nothing
    /// without a vault. The words carry the state, not a color.
    pub fn toolbar(&self) -> Option<Element<'_, Message>> {
        let (label, message) = match self.state {
            VaultState::Missing => return None,
            VaultState::Locked => (strings::VAULT_LOCKED_BUTTON, Message::OpenUnlock),
            VaultState::Unlocked => (strings::VAULT_LOCK_BUTTON, Message::Lock),
        };
        let button = key_button(text(label)).id(TOOLBAR_ID).on_press(message);
        Some(container(button).padding(6).into())
    }

    /// Draws the unlock dialog over `base` while it is open.
    pub fn overlay<'a, M: 'a>(
        &'a self,
        base: Element<'a, M>,
        wrap: impl Fn(vault_unlock::Message) -> M + 'a,
    ) -> Element<'a, M> {
        self.dialog.overlay(base, wrap)
    }

    #[cfg(test)]
    pub fn vault_is_unlocked(&self) -> bool {
        self.vault
            .as_ref()
            .is_some_and(|vault| guard(vault).is_unlocked())
    }
}

#[cfg(test)]
mod tests;
