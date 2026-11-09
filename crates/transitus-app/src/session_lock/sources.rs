//! External credential sources in the app (KeePass databases, the Bitwarden CLI): which
//! sources the vault gets, how a credential that links to one is read, and how a locked source
//! is unlocked.
//!
//! # Registry
//!
//! [`ExternalSources::sync`] builds a source for every entry of `credential-sources.toml` the
//! policy allows and attaches it to the vault. `SessionLock` runs it when a vault is attached
//! and each time the vault unlocks, so an edit of the file applies at the next unlock. A source
//! whose kind the policy forbids is never built: its links fail with
//! [`SourceError::Forbidden`], which the app words as "blocked by policy". The
//! `bitwarden_cli_path` policy replaces the configured `bw` executable. The vault locks every
//! source whenever it locks.
//!
//! # Reading a credential
//!
//! [`ExternalSources::read`] opens the entry under the vault's mutex and releases the mutex
//! before a link's source is called, so a slow `bw` call never holds the vault. A locked source
//! is unlocked from the vault password entry its configuration names, if any, and fetched once
//! more; an unattended reader does that only while `forbid_unattended_external_sources` is off.
//! [`ExternalSources::read_asking`] runs the source on the blocking pool and, for an attended
//! reader, asks the user through [`SourceUnlockHub`] when the source is still locked, then
//! retries once. Code on the UI thread opens the entry there ([`ExternalSources::open`], cheap)
//! and hands a link to [`ExternalSources::fetch_off_thread`] or
//! [`ExternalSources::fetch_asking`] in a task, so no source runs on the UI thread.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard};
use std::time::Instant;

use tokio::sync::{mpsc, oneshot};
use transitus_core::logging::Secret;
use transitus_core::model::{
    CredentialRef, CredentialSources, SourceConfig, SourceKind as ConfigKind,
    SourceUnlock as ConfigUnlock,
};
use transitus_core::settings::EffectiveSettings;
use transitus_core::storage::{LoadError, Loaded, SingletonStore};
use transitus_vault::{
    CredentialSource, EntryKind, EntryOrigin, Opened, PendingFetch, SourceError, SourceHandle,
    SourceId, SourceState, SourceUnlock, Vault, VaultEntry, VaultError,
};
use transitus_vault_bitwarden::BitwardenSource;

use super::SKIP_COOLDOWN;

/// Backups kept of `credential-sources.toml` (read here, written by the credential manager).
pub const SOURCES_BACKUPS: usize = 5;

/// Who reads a credential. An unattended reader (a script, the local API, an automatic
/// reconnect) is never asked anything and unlocks a source from its vault entry only while the
/// policy allows it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reader {
    Attended,
    Unattended,
}

/// The policy keys that decide which sources are built and how.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SourcePolicy {
    pub forbid_keepass: bool,
    pub forbid_bitwarden_cli: bool,
    /// Replaces every Bitwarden source's executable.
    pub bitwarden_cli_path: Option<PathBuf>,
    pub forbid_unattended: bool,
}

impl SourcePolicy {
    pub fn of(settings: &EffectiveSettings) -> Self {
        Self {
            forbid_keepass: settings.forbid_keepass_sources,
            forbid_bitwarden_cli: settings.forbid_bitwarden_cli_source,
            bitwarden_cli_path: settings.bitwarden_cli_path.clone(),
            forbid_unattended: settings.forbid_unattended_external_sources,
        }
    }

    fn forbids(&self, kind: &ConfigKind) -> bool {
        match kind {
            ConfigKind::KeePass { .. } => self.forbid_keepass,
            ConfigKind::BitwardenCli { .. } => self.forbid_bitwarden_cli,
        }
    }
}

/// What a configuration entry became at the last [`ExternalSources::sync`].
#[derive(Clone, PartialEq, Eq)]
struct Built {
    config: SourceConfig,
    /// The policy's `bw` executable at the time, which replaced the configured one.
    policy_cli: Option<PathBuf>,
}

/// What the app knows about each configured source beyond the vault's registry.
#[derive(Default)]
struct Rules {
    /// Every configured source, attached or not.
    configs: HashMap<SourceId, SourceConfig>,
    /// The sources this app built and attached.
    built: HashMap<SourceId, Built>,
    /// Configured sources whose kind the policy forbids.
    blocked: HashSet<SourceId>,
    forbid_unattended: bool,
}

/// The app's view of external credential sources, shared by every credential reader through
/// the vault slot. Cheap to clone; clones share their state.
#[derive(Clone)]
pub struct ExternalSources {
    rules: Arc<RwLock<Rules>>,
    hub: SourceUnlockHub,
}

impl Default for ExternalSources {
    /// Sources nobody answers for: an ask is refused at once.
    fn default() -> Self {
        Self::new().0
    }
}

impl fmt::Debug for ExternalSources {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExternalSources")
            .field("configured", &self.rules().configs.len())
            .finish_non_exhaustive()
    }
}

impl ExternalSources {
    /// The sources and the receiver of the source unlock requests their hub sends.
    pub fn new() -> (Self, mpsc::UnboundedReceiver<SourceId>) {
        let (hub, requests) = SourceUnlockHub::new();
        (
            Self {
                rules: Arc::default(),
                hub,
            },
            requests,
        )
    }

    fn rules(&self) -> RwLockReadGuard<'_, Rules> {
        self.rules.read().unwrap_or_else(PoisonError::into_inner)
    }

    /// Where the user is asked to unlock a source.
    pub fn hub(&self) -> &SourceUnlockHub {
        &self.hub
    }

    /// The configuration of source `id`, as of the last [`Self::sync`].
    pub fn config(&self, id: SourceId) -> Option<SourceConfig> {
        self.rules().configs.get(&id).cloned()
    }

    /// Whether the policy keeps source `id` from being used.
    pub fn is_blocked(&self, id: SourceId) -> bool {
        self.rules().blocked.contains(&id)
    }

    /// Reads `credential-sources.toml` in `config_dir`; a missing file is no sources, an
    /// unreadable one is logged and counts as none.
    pub fn load_config(config_dir: &Path) -> CredentialSources {
        let loaded = SingletonStore::<CredentialSources>::open(
            config_dir,
            CredentialSources::FILE_NAME,
            SOURCES_BACKUPS,
        )
        .map_err(|err| err.to_string())
        .and_then(|store| match store.load() {
            Ok(loaded) => Ok(loaded.into_value()),
            Err(LoadError::NotFound(_)) => Ok(CredentialSources::default()),
            Err(err) => Err(err.to_string()),
        });
        match loaded {
            Ok(sources) => sources,
            Err(err) => {
                tracing::warn!(error = %err, "the credential sources could not be read");
                CredentialSources::default()
            }
        }
    }

    /// Attaches a source for every entry of `config` that `policy` allows to `vault`, and
    /// detaches the ones this app attached earlier that are gone or now forbidden. A source
    /// whose configuration did not change stays attached as it is, unlocked or not.
    /// `data_dir` is the application data directory isolated `bw` data lives under.
    pub fn sync(
        &self,
        vault: &mut Vault,
        config: &CredentialSources,
        policy: &SourcePolicy,
        data_dir: &Path,
    ) {
        let mut rules = self.rules.write().unwrap_or_else(PoisonError::into_inner);
        let mut wanted = HashMap::new();
        let mut blocked = HashSet::new();
        for source in &config.sources {
            let id = SourceId(source.id);
            if policy.forbids(&source.kind) {
                blocked.insert(id);
                continue;
            }
            let built = Built {
                config: source.clone(),
                policy_cli: match source.kind {
                    ConfigKind::BitwardenCli { .. } => policy.bitwarden_cli_path.clone(),
                    ConfigKind::KeePass { .. } => None,
                },
            };
            let unchanged =
                rules.built.get(&id) == Some(&built) && vault.sources().get(id).is_some();
            if !unchanged {
                match Self::build(&built, data_dir) {
                    Some(backend) => vault.attach_source(backend),
                    None => {
                        vault.detach_source(id);
                        continue;
                    }
                }
            }
            wanted.insert(id, built);
        }
        for id in rules.built.keys() {
            if !wanted.contains_key(id) {
                vault.detach_source(*id);
            }
        }
        if !blocked.is_empty() {
            tracing::info!(
                count = blocked.len(),
                "credential sources blocked by policy are not used"
            );
        }
        rules.configs = config
            .sources
            .iter()
            .map(|source| (SourceId(source.id), source.clone()))
            .collect();
        rules.built = wanted;
        rules.blocked = blocked;
        rules.forbid_unattended = policy.forbid_unattended;
    }

    /// The backend for one allowed configuration; `None` when this build has no backend for
    /// its kind.
    fn build(built: &Built, data_dir: &Path) -> Option<Arc<dyn CredentialSource>> {
        let config = &built.config;
        match &config.kind {
            ConfigKind::KeePass { .. } => Self::keepass(config),
            ConfigKind::BitwardenCli { .. } => {
                let source = match &built.policy_cli {
                    Some(executable) => BitwardenSource::new(
                        SourceId(config.id),
                        executable.clone(),
                        config.bitwarden_data_dir(data_dir),
                    ),
                    None => BitwardenSource::from_config(config, data_dir)?,
                };
                Some(Arc::new(source))
            }
        }
    }

    #[cfg(feature = "keepass")]
    fn keepass(config: &SourceConfig) -> Option<Arc<dyn CredentialSource>> {
        transitus_vault_keepass::KeePassSource::from_config(config)
            .map(|source| Arc::new(source) as Arc<dyn CredentialSource>)
    }

    #[cfg(not(feature = "keepass"))]
    fn keepass(_config: &SourceConfig) -> Option<Arc<dyn CredentialSource>> {
        tracing::warn!("this build reads no KeePass databases; the source is not used");
        None
    }

    /// Tests: knows `config` for a source attached by hand (a `FakeSource`), and the unattended
    /// policy, without building anything.
    #[cfg(test)]
    pub(crate) fn set_rule_for_tests(&self, config: SourceConfig, forbid_unattended: bool) {
        let mut rules = self.rules.write().unwrap_or_else(PoisonError::into_inner);
        rules.configs.insert(SourceId(config.id), config);
        rules.forbid_unattended = forbid_unattended;
    }

    /// Tests: counts source `id` as one the policy blocks, without a configuration file.
    #[cfg(test)]
    pub(crate) fn block_for_tests(&self, id: SourceId) {
        let mut rules = self.rules.write().unwrap_or_else(PoisonError::into_inner);
        rules.blocked.insert(id);
    }

    /// The vault entry source `id` unlocks from, when its configuration names one.
    fn unlock_entry(&self, id: SourceId) -> Option<CredentialRef> {
        match self.rules().configs.get(&id)?.unlock {
            ConfigUnlock::VaultEntry(entry) => Some(entry),
            ConfigUnlock::Ask => None,
        }
    }

    /// Whether `reader` may unlock a source from its vault entry.
    fn may_unlock_from_entry(&self, reader: Reader) -> bool {
        reader == Reader::Attended || !self.rules().forbid_unattended
    }

    /// Opens `id` in `vault`, released again before this returns. A link whose source the
    /// policy blocks fails with [`SourceError::Forbidden`].
    pub fn open(&self, vault: &Mutex<Vault>, id: CredentialRef) -> transitus_vault::Result<Opened> {
        let opened = guard(vault).open_entry(id);
        opened.map_err(|err| self.blocked_error(err))
    }

    fn blocked_error(&self, err: VaultError) -> VaultError {
        match err {
            VaultError::SourceNotAttached(source) if self.is_blocked(source) => {
                VaultError::Source {
                    source,
                    error: SourceError::Forbidden,
                }
            }
            other => other,
        }
    }

    /// Reads `id` from `vault`: a local entry as [`Vault::get_entry`] reads it, a link from
    /// its source with the vault released (see the module docs). Blocking: a source may take
    /// seconds.
    pub fn read(
        &self,
        vault: &Mutex<Vault>,
        id: CredentialRef,
        reader: Reader,
    ) -> transitus_vault::Result<Loaded<VaultEntry>> {
        match self.open(vault, id)? {
            Opened::Local(loaded) => Ok(loaded),
            Opened::External(pending) => self.fetch(vault, &pending, reader),
        }
    }

    /// Fetches a link; a locked source that unlocks from a vault entry is unlocked and fetched
    /// once more. Blocking; the vault is held only while the unlock entry is read.
    pub fn fetch(
        &self,
        vault: &Mutex<Vault>,
        pending: &PendingFetch,
        reader: Reader,
    ) -> transitus_vault::Result<Loaded<VaultEntry>> {
        let first = pending.fetch();
        if !is_source_locked(&first) || !self.may_unlock_from_entry(reader) {
            return first;
        }
        let Some(entry) = self.unlock_entry(pending.source().id()) else {
            return first;
        };
        match Self::unlock_from_entry(vault, pending.source(), entry) {
            Ok(()) => pending.fetch(),
            Err(err) => {
                tracing::warn!(source = %pending.source().id(), error = %err, "the credential source could not be unlocked from its vault entry");
                first
            }
        }
    }

    /// Unlocks `source` with the password of vault entry `entry`, which must be a local
    /// password entry: a link is refused, so sources never chain. The password is dropped
    /// (and wiped) once the source has it.
    pub fn unlock_from_entry(
        vault: &Mutex<Vault>,
        source: &SourceHandle,
        entry: CredentialRef,
    ) -> transitus_vault::Result<()> {
        let password = Self::unlock_password(&guard(vault), entry)?;
        source.unlock(SourceUnlock::Password(password))
    }

    /// The password of `entry` for unlocking a source: [`VaultError::ExternalEntry`] for a
    /// link, [`VaultError::MalformedEntry`] for an entry that holds no password.
    pub fn unlock_password(
        vault: &Vault,
        entry: CredentialRef,
    ) -> transitus_vault::Result<Secret<String>> {
        match vault.get_entry(entry)?.into_value().kind {
            EntryKind::Password(password) => Ok(password),
            EntryKind::SshKey { .. } | EntryKind::KeyFileRef(_) => Err(VaultError::MalformedEntry(
                "the source's unlock entry holds no password",
            )),
        }
    }

    /// [`Self::read`] off the async runtime: the source runs on the blocking pool. An attended
    /// reader whose source is still locked asks the user through the hub and, once it is
    /// unlocked, reads once more.
    pub async fn read_asking(
        &self,
        vault: Arc<Mutex<Vault>>,
        id: CredentialRef,
        reader: Reader,
    ) -> transitus_vault::Result<Loaded<VaultEntry>> {
        let first = self.read_off_thread(Arc::clone(&vault), id, reader).await;
        if reader == Reader::Unattended {
            return first;
        }
        match locked_source(&first) {
            Some(source) if self.hub.ask(source).await => {
                self.read_off_thread(vault, id, reader).await
            }
            _ => first,
        }
    }

    /// [`Self::read`] from async code without asking anyone: a local entry is decrypted on the
    /// calling task, a link's source runs on the blocking pool.
    pub async fn read_off_thread(
        &self,
        vault: Arc<Mutex<Vault>>,
        id: CredentialRef,
        reader: Reader,
    ) -> transitus_vault::Result<Loaded<VaultEntry>> {
        match self.open(&vault, id)? {
            Opened::Local(loaded) => Ok(loaded),
            Opened::External(pending) => self.fetch_off_thread(vault, pending, reader).await,
        }
    }

    /// [`Self::fetch`] on the blocking pool, for a link opened with [`Self::open`] on a thread
    /// that must not wait for a source (the UI thread).
    pub async fn fetch_off_thread(
        &self,
        vault: Arc<Mutex<Vault>>,
        pending: PendingFetch,
        reader: Reader,
    ) -> transitus_vault::Result<Loaded<VaultEntry>> {
        self.fetch_keeping(vault, pending, reader).await.0
    }

    /// [`Self::fetch_off_thread`] that, for an attended reader whose source is still locked,
    /// asks the user through the hub and, once it is unlocked, fetches once more.
    pub async fn fetch_asking(
        &self,
        vault: Arc<Mutex<Vault>>,
        pending: PendingFetch,
        reader: Reader,
    ) -> transitus_vault::Result<Loaded<VaultEntry>> {
        let (first, pending) = self
            .fetch_keeping(Arc::clone(&vault), pending, reader)
            .await;
        let Some(pending) = pending.filter(|_| reader == Reader::Attended) else {
            return first;
        };
        match locked_source(&first) {
            Some(source) if self.hub.ask(source).await => {
                self.fetch_keeping(vault, pending, reader).await.0
            }
            _ => first,
        }
    }

    /// Fetches `pending` on the blocking pool and hands it back for another try; `None` when
    /// the blocking task was lost.
    async fn fetch_keeping(
        &self,
        vault: Arc<Mutex<Vault>>,
        pending: PendingFetch,
        reader: Reader,
    ) -> (
        transitus_vault::Result<Loaded<VaultEntry>>,
        Option<PendingFetch>,
    ) {
        let source = pending.source().id();
        let sources = self.clone();
        let fetched = tokio::task::spawn_blocking(move || {
            let read = sources.fetch(&vault, &pending, reader);
            (read, pending)
        })
        .await;
        match fetched {
            Ok((read, pending)) => (read, Some(pending)),
            Err(_) => (
                Err(VaultError::Source {
                    source,
                    error: SourceError::Unavailable("the read was interrupted".to_owned()),
                }),
                None,
            ),
        }
    }

    /// Whether `id` gives a password now without calling a source: a local password entry, or
    /// a link whose source is attached and unlocked. For checks that run often (whether a
    /// dialog must ask); the read itself may still fail.
    pub fn password_ready(&self, vault: &Mutex<Vault>, id: CredentialRef) -> bool {
        self.ready(vault, id, true)
    }

    /// [`Self::password_ready`] for any kind of local entry.
    pub fn readable(&self, vault: &Mutex<Vault>, id: CredentialRef) -> bool {
        self.ready(vault, id, false)
    }

    fn ready(&self, vault: &Mutex<Vault>, id: CredentialRef, password_only: bool) -> bool {
        let vault = guard(vault);
        match vault.entry_origin(id) {
            Ok(EntryOrigin::Local) => vault.get_entry(id).is_ok_and(|loaded| {
                !password_only || matches!(loaded.value().kind, EntryKind::Password(_))
            }),
            Ok(EntryOrigin::External(link)) => vault
                .sources()
                .get(link.source)
                .is_some_and(|source| source.state() == SourceState::Unlocked),
            Err(_) => false,
        }
    }

    /// The source the user must unlock before `id` can be read: a link whose attached source
    /// is locked, unlocks by asking and was not skipped a moment ago. `None` for anything
    /// else, a source that unlocks from its vault entry included (the read does that).
    pub fn awaits_unlock(&self, vault: &Vault, id: CredentialRef) -> Option<SourceId> {
        let EntryOrigin::External(link) = vault.entry_origin(id).ok()? else {
            return None;
        };
        let source = vault.sources().get(link.source)?;
        let waits = source.state() == SourceState::Locked
            && self.unlock_entry(link.source).is_none()
            && !self.hub.cooling_down(link.source, Instant::now());
        waits.then_some(link.source)
    }
}

fn guard(vault: &Mutex<Vault>) -> MutexGuard<'_, Vault> {
    vault.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Whether a read failed only because the link's source is locked.
pub fn is_source_locked<T>(result: &transitus_vault::Result<T>) -> bool {
    locked_source(result).is_some()
}

/// The source a read found locked, when that is why it failed.
pub fn locked_source<T>(result: &transitus_vault::Result<T>) -> Option<SourceId> {
    match result {
        Err(VaultError::Source {
            source,
            error: SourceError::Locked,
        }) => Some(*source),
        _ => None,
    }
}

/// Whether a read failed because the policy blocks the link's source.
pub fn is_source_blocked(err: &VaultError) -> bool {
    matches!(
        err,
        VaultError::Source {
            error: SourceError::Forbidden,
            ..
        }
    )
}

/// How credential readers ask the UI to unlock one source: one dialog answers every reader
/// waiting for that source. Cheap to clone.
///
/// The same cool-down as the vault's `UnlockHub`, kept per source: after the user skips a
/// source, asks for it are refused for [`SKIP_COOLDOWN`], so a reconnect loop cannot bring
/// its dialog back right after each Skip. Only the dialog's Unlock unlocks a source.
#[derive(Clone)]
pub struct SourceUnlockHub {
    notify: mpsc::UnboundedSender<SourceId>,
    waiting: Arc<Mutex<BTreeMap<SourceId, Vec<oneshot::Sender<bool>>>>>,
    /// When each source was last skipped, on the monotonic clock.
    skipped: Arc<Mutex<HashMap<SourceId, Instant>>>,
}

impl fmt::Debug for SourceUnlockHub {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SourceUnlockHub")
    }
}

impl SourceUnlockHub {
    pub(crate) fn new() -> (Self, mpsc::UnboundedReceiver<SourceId>) {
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

    fn waiting(&self) -> MutexGuard<'_, BTreeMap<SourceId, Vec<oneshot::Sender<bool>>>> {
        self.waiting.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn skipped(&self) -> MutexGuard<'_, HashMap<SourceId, Instant>> {
        self.skipped.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Asks the user to unlock `source` and waits: `true` once it is unlocked, `false` when
    /// the user skipped it, skipped it a moment ago or nobody can answer.
    pub async fn ask(&self, source: SourceId) -> bool {
        self.ask_at(source, Instant::now()).await
    }

    pub(crate) async fn ask_at(&self, source: SourceId, now: Instant) -> bool {
        if self.cooling_down(source, now) {
            return false;
        }
        let (answer, answered) = oneshot::channel();
        self.waiting().entry(source).or_default().push(answer);
        if self.notify.send(source).is_err() {
            return false;
        }
        answered.await.unwrap_or(false)
    }

    /// Whether `source` was skipped less than [`SKIP_COOLDOWN`] before `now`.
    pub fn cooling_down(&self, source: SourceId, now: Instant) -> bool {
        self.skipped()
            .get(&source)
            .is_some_and(|at| now.saturating_duration_since(*at) < SKIP_COOLDOWN)
    }

    /// Whether a reader still waits for `source` (readers that gave up are dropped).
    pub fn has_waiting(&self, source: SourceId) -> bool {
        let mut waiting = self.waiting();
        let Some(answers) = waiting.get_mut(&source) else {
            return false;
        };
        answers.retain(|answer| !answer.is_closed());
        if answers.is_empty() {
            waiting.remove(&source);
            return false;
        }
        true
    }

    /// The first source a reader still waits for.
    pub fn next_waiting(&self) -> Option<SourceId> {
        let sources: Vec<SourceId> = self.waiting().keys().copied().collect();
        sources.into_iter().find(|source| self.has_waiting(*source))
    }

    pub fn answer(&self, source: SourceId, unlocked: bool) {
        self.answer_at(source, unlocked, false, Instant::now());
    }

    /// Answers every reader waiting for `source`. A refusal starts the source's cool-down when
    /// it left a reader waiting or `held` (something else waited for the dialog); an unlock
    /// ends it.
    pub(crate) fn answer_at(&self, source: SourceId, unlocked: bool, held: bool, now: Instant) {
        let waiting = self.waiting().remove(&source).unwrap_or_default();
        if unlocked {
            self.skipped().remove(&source);
        } else if held || !waiting.is_empty() {
            self.skipped().insert(source, now);
        }
        for answer in waiting {
            let _ = answer.send(unlocked);
        }
    }
}
