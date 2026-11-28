//! The Bitwarden CLI (`bw`) as a read-only [`CredentialSource`].
//!
//! Every operation runs `bw` as a short-lived child process; nothing of Bitwarden is linked,
//! and `bw serve` is never used (its local REST server would let any local process read the
//! unlocked vault). The user signs in once with `bw login` in their own shell
//! ([`BitwardenSource::login_command`]); Transitus only unlocks, reads and locks.
//!
//! Secret handling:
//! - The master password reaches `bw unlock` only through `--passwordenv` and a variable with
//!   a random name in the child's environment; argv never carries a secret.
//! - The session key is the only thing kept while unlocked, and reaches later calls only as
//!   the child's `BW_SESSION`.
//! - Every child starts from an empty environment plus [`INHERITED_ENV`].
//! - Item JSON is read from a zeroized buffer, and only the fields a call needs are
//!   deserialized.
//!
//! The CLI keeps its login and its own unlocked state in a data directory. A source normally
//! gets one of its own ([`DATA_DIR_VAR`]), so locking it never locks the user's shell
//! sessions of `bw`; without one it shares the CLI's default directory with them.

#![warn(clippy::unwrap_used, clippy::expect_used)]

mod command_line;
#[cfg(feature = "fuzzing")]
pub mod fuzzing;
mod item;
mod lock_runs;
mod runner;
mod version;

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::thread;
use std::time::Duration;

use transitus_core::logging::Secret;
use transitus_core::model::{SourceConfig, SourceKind as ConfigKind};
use transitus_vault::{
    CredentialSource, EntryKind, ExternalItem, ExternalKind, ExternalSecret, SourceError, SourceId,
    SourceKind, SourceState, SourceUnlock,
};
use uuid::Uuid;

pub use crate::command_line::ShellCommand;
pub use crate::item::MAX_SEARCH_CHARS;
use crate::item::{FetchedItem, ListedItem, SearchRefusal, Status};
use crate::lock_runs::{LockRun, LockRuns};
use crate::runner::{Cli, Lingering, Output, RunError};
pub use crate::runner::{DATA_DIR_VAR, INHERITED_ENV, Limits, SESSION_VAR};
pub use crate::version::REFUSED_VERSIONS;

/// Shown when the CLI has no signed-in account in its data directory.
pub const SIGN_IN_REASON: &str = "sign in with bw login first";
const NOT_FOUND_ON_PATH: &str = "the Bitwarden CLI (bw) was not found on PATH";
const NOT_ABSOLUTE: &str = "the Bitwarden CLI path is not absolute";
/// Prefix of the variable that carries the master password to `bw unlock`.
const PASSWORD_VAR_PREFIX: &str = "TRANSITUS_BW_";
/// How long a dropped source, or a process about to end, waits for its `bw lock` calls.
pub const LOCK_WAIT: Duration = Duration::from_secs(5);

/// Waits at most `within` for every `bw lock` this process started, so it does not end
/// before they leave the CLI's data directories locked; `true` when none still runs. A
/// source runs `bw lock` in the background ([`CredentialSource::lock`] returns at once), so
/// call this after the final lock, before the process exits.
pub fn wait_for_locks(within: Duration) -> bool {
    LockRuns::process().wait(Some(within))
}

/// Runs `bw lock` for every live source that holds a session key or is unlocking, then
/// waits at most `within` for every `bw lock` this process started; `true` when none still
/// runs. For the end of a process whose sources may never be dropped. Safe to call again.
pub fn lock_all_and_wait(within: Duration) -> bool {
    let live: Vec<_> = {
        let mut tracked = TRACKED.lock().unwrap_or_else(PoisonError::into_inner);
        tracked.retain(|entry| entry.state.strong_count() > 0);
        tracked
            .iter()
            .filter_map(|entry| {
                Some((
                    entry.id,
                    entry.state.upgrade()?,
                    Arc::clone(&entry.cli),
                    Arc::clone(&entry.lock_runs),
                ))
            })
            .collect()
    };
    for (id, state, cli, lock_runs) in &live {
        lock_state(*id, state, cli, lock_runs, true);
    }
    wait_for_locks(within)
}

/// Bumps the epoch, drops the session key and runs `bw lock` in the background when a
/// session was held or, with `include_unlocking`, an unlock is running.
fn lock_state(
    id: SourceId,
    state: &Mutex<State>,
    cli: &Arc<Cli>,
    lock_runs: &Arc<LockRuns>,
    include_unlocking: bool,
) {
    let (previous, unlocking) = {
        let mut state = state.lock().unwrap_or_else(PoisonError::into_inner);
        state.epoch = state.epoch.wrapping_add(1);
        (state.session.take(), state.unlocking > 0)
    };
    if previous.is_some() || (include_unlocking && unlocking) {
        drop(previous);
        spawn_lock(id, cli, lock_runs, None);
    }
}

/// Runs `bw lock` on a background thread; returns at once. With `after`, the lock waits
/// first for what a killed call left running.
fn spawn_lock(id: SourceId, cli: &Arc<Cli>, lock_runs: &Arc<LockRuns>, after: Option<Lingering>) {
    let cli = Arc::clone(cli);
    let lock_run = LockRun::start(Arc::clone(lock_runs));
    let spawned = thread::Builder::new()
        .name("bw-lock".to_owned())
        .spawn(move || {
            // Owned by the thread, so the call counts as running until the thread ends.
            let _lock_run = lock_run;
            if let Some(lingering) = after
                && !lingering.wait_ended(cli.limits().unlock_timeout)
            {
                tracing::warn!(source = %id, "a killed bw call still runs; locking anyway");
            }
            match run(
                &cli,
                &["lock", "--nointeraction"],
                &[],
                cli.limits().call_timeout,
            ) {
                Ok(output) if output.status.success() => {}
                Ok(output) => tracing::warn!(
                    source = %id,
                    code = output.status.code(),
                    "bw lock failed"
                ),
                Err(error) => tracing::warn!(source = %id, %error, "bw lock failed"),
            }
        });
    if spawned.is_err() {
        tracing::warn!(source = %id, "could not start bw lock");
    }
}

/// A Bitwarden account reached through the `bw` CLI.
pub struct BitwardenSource {
    id: SourceId,
    /// `Err` holds why no executable can be run; the source is `Unavailable` then.
    cli: Result<Arc<Cli>, &'static str>,
    state: Arc<Mutex<State>>,
    /// `bw lock` calls still running. An unlock waits for them, so a lock started earlier
    /// cannot end the session the unlock is about to open.
    lock_runs: Arc<LockRuns>,
}

#[derive(Default)]
struct State {
    session: Option<Secret<String>>,
    /// Advances on every lock, so a call that started before a lock never commits.
    epoch: u64,
    /// Why the last call found the source unusable (no signed-in account, a refused
    /// version). Cleared by a successful unlock.
    unavailable: Option<String>,
    /// Unlocks running now; their session key is not held yet.
    unlocking: usize,
}

/// The shared parts of a source that started an unlock, enough to lock it without owning it.
struct Tracked {
    id: SourceId,
    cli: Arc<Cli>,
    state: Weak<Mutex<State>>,
    lock_runs: Arc<LockRuns>,
}

/// Sources that started an unlock. Held weakly, so a dropped source is not kept alive.
static TRACKED: Mutex<Vec<Tracked>> = Mutex::new(Vec::new());

/// Counts an unlock in [`State::unlocking`] until dropped.
struct Unlocking<'a>(&'a Mutex<State>);

impl Drop for Unlocking<'_> {
    fn drop(&mut self) {
        let mut state = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        state.unlocking = state.unlocking.saturating_sub(1);
    }
}

impl BitwardenSource {
    /// A locked source running `executable` (an absolute path) with `data_dir` as the CLI's
    /// data directory; `None` leaves the CLI on its own default, shared with the user's
    /// shells.
    pub fn new(id: SourceId, executable: PathBuf, data_dir: Option<PathBuf>) -> Self {
        let cli = if executable.is_absolute() {
            Ok(Arc::new(Cli::new(executable, data_dir, Limits::default())))
        } else {
            Err(NOT_ABSOLUTE)
        };
        Self::with_cli(id, cli)
    }

    /// The source a configuration describes; `None` when it is not a Bitwarden source. A
    /// missing executable is looked up on `PATH` now; when that finds nothing the source is
    /// `Unavailable`. `app_data_dir` is the application data directory an isolated CLI data
    /// directory lives under.
    pub fn from_config(config: &SourceConfig, app_data_dir: &Path) -> Option<Self> {
        let ConfigKind::BitwardenCli { executable, .. } = &config.kind else {
            return None;
        };
        let id = SourceId(config.id);
        let data_dir = config.bitwarden_data_dir(app_data_dir);
        Some(match executable.clone().or_else(Self::find_executable) {
            Some(executable) => Self::new(id, executable, data_dir),
            None => Self::with_cli(id, Err(NOT_FOUND_ON_PATH)),
        })
    }

    /// Replaces the default time and size limits.
    pub fn with_limits(mut self, limits: Limits) -> Self {
        let cli = std::mem::replace(&mut self.cli, Err(NOT_ABSOLUTE));
        self.cli = cli.map(|cli| {
            let cli = Arc::try_unwrap(cli).unwrap_or_else(|shared| {
                Cli::new(
                    shared.executable().to_owned(),
                    shared.data_dir().map(Path::to_owned),
                    shared.limits(),
                )
            });
            Arc::new(cli.with_limits(limits))
        });
        self
    }

    fn with_cli(id: SourceId, cli: Result<Arc<Cli>, &'static str>) -> Self {
        Self {
            id,
            cli,
            state: Arc::default(),
            lock_runs: Arc::default(),
        }
    }

    /// The first `bw` on `PATH`, as an absolute path: `bw.exe` or the npm shim `bw.cmd` on
    /// Windows, an executable `bw` elsewhere. Relative `PATH` entries are skipped.
    pub fn find_executable() -> Option<PathBuf> {
        let names: &[&str] = if cfg!(windows) {
            &["bw.exe", "bw.cmd"]
        } else {
            &["bw"]
        };
        let path = std::env::var_os("PATH")?;
        std::env::split_paths(&path)
            .filter(|dir| dir.is_absolute())
            .flat_map(|dir| names.iter().map(move |name| dir.join(name)))
            .find(|candidate| is_executable(candidate))
    }

    pub fn executable(&self) -> Option<&Path> {
        self.cli.as_ref().ok().map(|cli| cli.executable())
    }

    /// The CLI data directory this source points `bw` at; `None` for the CLI's default.
    pub fn data_dir(&self) -> Option<&Path> {
        self.cli.as_ref().ok().and_then(|cli| cli.data_dir())
    }

    /// `bw <args>` as the user runs it in their own shell against this source's data
    /// directory, e.g. `["config", "server", "https://vault.example.com"]`. `None` while no
    /// executable is known.
    pub fn command_line(&self, args: &[&str]) -> Option<ShellCommand> {
        let cli = self.cli.as_ref().ok()?;
        Some(ShellCommand {
            program: cli.executable().to_owned(),
            args: args.iter().map(|arg| (*arg).to_owned()).collect(),
            env: cli
                .data_dir()
                .map(|dir| (DATA_DIR_VAR.to_owned(), dir.to_owned()))
                .into_iter()
                .collect(),
        })
    }

    /// The `bw login` the user runs once before the source can unlock.
    pub fn login_command(&self) -> Option<ShellCommand> {
        self.command_line(&["login"])
    }

    /// Asks the CLI (`bw --version`, `bw status`) whether the source is usable now, and
    /// updates [`CredentialSource::state`] to match: a session key the CLI no longer
    /// accepts (another `bw lock` on the same data directory) is dropped. Blocking; call off
    /// the UI thread.
    pub fn refresh_state(&self) -> SourceState {
        let cli = match self.cli() {
            Ok(cli) => cli,
            Err(error) => return unavailable_state(error),
        };
        if let Err(error) = self.check_version(&cli) {
            return unavailable_state(error);
        }
        let (session, epoch) = {
            let state = self.inner();
            (state.session.as_ref().map(copy_secret), state.epoch)
        };
        match self.status(&cli, session.as_ref()) {
            Ok(CliStatus::Unlocked) if session.is_some() => {}
            Ok(CliStatus::Unlocked | CliStatus::Locked) => {
                self.forget_session(epoch);
                self.inner().unavailable = None;
            }
            Ok(CliStatus::Unauthenticated) => {
                self.forget_session(epoch);
                self.inner().unavailable = Some(SIGN_IN_REASON.to_owned());
            }
            Err(error) => return unavailable_state(error),
        }
        self.state()
    }

    fn inner(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn cli(&self) -> Result<Arc<Cli>, SourceError> {
        self.cli
            .as_ref()
            .map(Arc::clone)
            .map_err(|reason| SourceError::Unavailable((*reason).to_owned()))
    }

    /// A copy of the session key and the epoch it belongs to; `Locked` without one.
    fn session(&self) -> Result<(Secret<String>, u64), SourceError> {
        let state = self.inner();
        let session = state.session.as_ref().ok_or(SourceError::Locked)?;
        Ok((copy_secret(session), state.epoch))
    }

    /// Drops the session key unless the source locked since `epoch`; for a key the CLI
    /// already rejects, so no `bw lock` is needed.
    fn forget_session(&self, epoch: u64) {
        let previous = {
            let mut state = self.inner();
            if state.epoch != epoch {
                return;
            }
            state.epoch = state.epoch.wrapping_add(1);
            state.session.take()
        };
        drop(previous);
    }

    /// `Locked` (and the result dropped) when the source locked while a call ran.
    fn check_epoch(&self, epoch: u64) -> Result<(), SourceError> {
        if self.inner().epoch == epoch {
            Ok(())
        } else {
            Err(SourceError::Locked)
        }
    }

    fn mark_unavailable(&self, reason: &str) -> SourceError {
        self.inner().unavailable = Some(reason.to_owned());
        SourceError::Unavailable(reason.to_owned())
    }

    /// The version `bw --version` prints, first line only; `None` while no executable is known
    /// or the call fails. Blocking; call off the UI thread.
    pub fn version(&self) -> Option<String> {
        let cli = self.cli.as_ref().ok()?;
        let output = run(cli, &["--version"], &[], cli.limits().call_timeout).ok()?;
        if !output.status.success() {
            return None;
        }
        let printed = String::from_utf8_lossy(&output.stdout);
        let line = printed.lines().next()?.trim();
        (!line.is_empty() && line.len() <= 64).then(|| line.to_owned())
    }

    /// Refuses a known-bad release: from the npm package before running anything, then
    /// from `bw --version`.
    fn check_version(&self, cli: &Cli) -> Result<(), SourceError> {
        let installed = version::npm_package_version(cli.executable());
        if let Some(refused) = installed.as_deref().and_then(version::refused) {
            return Err(self.mark_unavailable(&refused_reason(refused)));
        }
        let output = run(cli, &["--version"], &[], cli.limits().call_timeout)?;
        if !output.status.success() {
            return Err(failed("bw --version", &output));
        }
        let printed = String::from_utf8_lossy(&output.stdout);
        if let Some(refused) = version::refused(&printed) {
            return Err(self.mark_unavailable(&refused_reason(refused)));
        }
        Ok(())
    }

    fn status(
        &self,
        cli: &Cli,
        session: Option<&Secret<String>>,
    ) -> Result<CliStatus, SourceError> {
        let secrets: Vec<(&str, &str)> = session
            .map(|key| (SESSION_VAR, key.expose_secret().as_str()))
            .into_iter()
            .collect();
        let output = run(
            cli,
            &["status", "--nointeraction"],
            &secrets,
            cli.limits().call_timeout,
        )?;
        if !output.status.success() {
            return Err(failed("bw status", &output));
        }
        let status: Status =
            serde_json::from_slice(&output.stdout).map_err(|_| unreadable("bw status"))?;
        match status.status.as_str() {
            "unlocked" => Ok(CliStatus::Unlocked),
            "locked" => Ok(CliStatus::Locked),
            "unauthenticated" => Ok(CliStatus::Unauthenticated),
            _ => Err(unreadable("bw status")),
        }
    }

    /// Classifies a failed `bw unlock`: a rejected password, else `bw status` tells whether
    /// any account is signed in.
    fn unlock_failure(&self, cli: &Cli, output: &Output) -> SourceError {
        if output.stderr_says("invalid master password") {
            return SourceError::BadUnlock;
        }
        match self.status(cli, None) {
            Ok(CliStatus::Unauthenticated) => self.mark_unavailable(SIGN_IN_REASON),
            _ => failed("bw unlock", output),
        }
    }

    /// Classifies a failed call made with the session key.
    fn session_call_failure(&self, epoch: u64, call: &str, output: &Output) -> SourceError {
        if output.stderr_says("not found") {
            SourceError::NotFound
        } else if output.stderr_says("not logged in") {
            self.forget_session(epoch);
            self.mark_unavailable(SIGN_IN_REASON)
        } else if output.stderr_says("is locked") {
            // Another `bw lock` on the same data directory ended the session.
            self.forget_session(epoch);
            SourceError::Locked
        } else {
            failed(call, output)
        }
    }

    /// Waits at most `within` for the `bw lock` calls this source started; `true` when none
    /// still runs. [`CredentialSource::lock`] does not wait for them.
    pub fn wait_for_locks(&self, within: Duration) -> bool {
        self.lock_runs.wait(Some(within))
    }

    fn spawn_cli_lock(&self, after: Option<Lingering>) {
        if let Ok(cli) = self.cli() {
            spawn_lock(self.id, &cli, &self.lock_runs, after);
        }
    }

    /// Makes this source reachable by [`lock_all_and_wait`] and counts the unlock that
    /// follows until the returned guard drops.
    fn track_unlock(&self, cli: &Arc<Cli>) -> Unlocking<'_> {
        self.inner().unlocking += 1;
        let mut tracked = TRACKED.lock().unwrap_or_else(PoisonError::into_inner);
        tracked.retain(|entry| entry.state.strong_count() > 0);
        if !tracked
            .iter()
            .any(|entry| Weak::ptr_eq(&entry.state, &Arc::downgrade(&self.state)))
        {
            tracked.push(Tracked {
                id: self.id,
                cli: Arc::clone(cli),
                state: Arc::downgrade(&self.state),
                lock_runs: Arc::clone(&self.lock_runs),
            });
        }
        Unlocking(&self.state)
    }
}

impl Drop for BitwardenSource {
    /// Locks a source still holding a session, so the CLI's data directory is not left
    /// unlocked under a key nobody holds any more, and waits up to [`LOCK_WAIT`] for its
    /// `bw lock` calls.
    fn drop(&mut self) {
        self.lock();
        if !self.lock_runs.wait(Some(LOCK_WAIT)) {
            tracing::warn!(source = %self.id, "bw lock still runs as the source is dropped");
        }
    }
}

impl fmt::Debug for BitwardenSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BitwardenSource")
            .field("id", &self.id)
            .field("executable", &self.executable())
            .field("data_dir", &self.data_dir())
            .finish_non_exhaustive()
    }
}

impl CredentialSource for BitwardenSource {
    fn id(&self) -> SourceId {
        self.id
    }

    fn kind(&self) -> SourceKind {
        SourceKind::BitwardenCli
    }

    /// From what this source knows without running `bw`: `Unlocked` while it holds a session
    /// key, `Unavailable` without an executable or after the CLI reported no signed-in
    /// account or a refused version, else `Locked`. [`BitwardenSource::refresh_state`] asks
    /// the CLI.
    fn state(&self) -> SourceState {
        if let Err(reason) = &self.cli {
            return SourceState::Unavailable((*reason).to_owned());
        }
        let state = self.inner();
        if state.session.is_some() {
            SourceState::Unlocked
        } else if let Some(reason) = &state.unavailable {
            SourceState::Unavailable(reason.clone())
        } else {
            SourceState::Locked
        }
    }

    /// Checks the CLI version, then runs `bw unlock --raw --passwordenv <random name>`.
    /// [`SourceUnlock::Nothing`] and an empty password are `BadUnlock` without a call.
    fn unlock(&self, secret: SourceUnlock) -> Result<(), SourceError> {
        let SourceUnlock::Password(password) = secret else {
            return Err(SourceError::BadUnlock);
        };
        if password.expose_secret().is_empty() {
            return Err(SourceError::BadUnlock);
        }
        let cli = self.cli()?;
        let _unlocking = self.track_unlock(&cli);
        self.lock_runs.wait(None);
        let epoch = self.inner().epoch;
        self.check_version(&cli)?;
        let variable = format!("{PASSWORD_VAR_PREFIX}{}", Uuid::new_v4().simple());
        let ran = cli.run_or_linger(
            &[
                "unlock",
                "--raw",
                "--nointeraction",
                "--passwordenv",
                &variable,
            ],
            &[(&variable, password.expose_secret())],
            cli.limits().unlock_timeout,
        );
        drop(password);
        let output = match ran {
            Ok(output) => output,
            Err((error, lingering)) => {
                if lingering.is_some() {
                    // A killed unlock may still finish in a grandchild (a wrapper's `node`)
                    // and leave the CLI unlocked; lock after it, as far as its pipes tell.
                    self.spawn_cli_lock(lingering);
                }
                return Err(source_error(error));
            }
        };
        if !output.status.success() {
            return Err(self.unlock_failure(&cli, &output));
        }
        let Some(session) = item::session_key(&output.stdout).map(Secret::new) else {
            // The CLI reported success, so it may hold a session this source cannot use.
            self.spawn_cli_lock(None);
            return Err(unreadable("bw unlock"));
        };
        let committed = {
            let mut state = self.inner();
            if state.epoch == epoch {
                state.session = Some(session);
                state.unavailable = None;
                true
            } else {
                false
            }
        };
        if committed {
            Ok(())
        } else {
            // Locked while unlocking: the CLI holds a session nobody will use; end it.
            self.spawn_cli_lock(None);
            Err(SourceError::Locked)
        }
    }

    /// Drops the session key (zeroized), then runs `bw lock` in the background when a
    /// session was held; returns at once ([`BitwardenSource::wait_for_locks`],
    /// [`wait_for_locks`]).
    fn lock(&self) {
        if let Ok(cli) = &self.cli {
            lock_state(self.id, &self.state, cli, &self.lock_runs, false);
        } else {
            let mut state = self.inner();
            state.epoch = state.epoch.wrapping_add(1);
        }
    }

    /// `bw get item <id>`; only a login's username and password are read.
    fn fetch(&self, item: Uuid, expects: ExternalKind) -> Result<ExternalSecret, SourceError> {
        let cli = self.cli()?;
        let (session, epoch) = self.session()?;
        let id = item.hyphenated().to_string();
        let output = run(
            &cli,
            &["get", "item", &id, "--nointeraction"],
            &[(SESSION_VAR, session.expose_secret())],
            cli.limits().call_timeout,
        )?;
        drop(session);
        if !output.status.success() {
            return Err(self.session_call_failure(epoch, "bw get item", &output));
        }
        let mut fetched: FetchedItem =
            serde_json::from_slice(&output.stdout).map_err(|_| unreadable("bw get item"))?;
        drop(output);
        self.check_epoch(epoch)?;
        if Uuid::try_parse(&fetched.id).ok() != Some(item) {
            return Err(SourceError::NotFound);
        }
        if !fetched.is_login() {
            return Err(SourceError::WrongKind);
        }
        let login = fetched.login.as_mut().ok_or(SourceError::WrongKind)?;
        let kind = match expects {
            ExternalKind::Password => {
                let password = login.password.take().ok_or(SourceError::WrongKind)?;
                EntryKind::Password(Secret::new(password))
            }
        };
        let username = login
            .username
            .take()
            .filter(|name| !name.is_empty())
            .map(Secret::new);
        let details = item::details(login.uris.take(), std::mem::take(&mut fetched.fields));
        Ok(ExternalSecret {
            username,
            kind,
            host: details.host,
            fields: details.fields,
        })
    }

    /// `bw list items --search <query>`, logins only, ordered by name then id. An empty
    /// query lists nothing (the CLI would print every item with its secrets); a query that
    /// is too long, holds a control character or starts with `-` is refused as
    /// `Unavailable` without a call.
    fn browse(&self, query: &str, limit: usize) -> Result<Vec<ExternalItem>, SourceError> {
        let cli = self.cli()?;
        let (session, epoch) = self.session()?;
        let term = match item::search_term(query) {
            Ok(Some(term)) => term,
            Ok(None) => return Ok(Vec::new()),
            Err(refusal) => return Err(SourceError::Unavailable(search_reason(refusal))),
        };
        if limit == 0 {
            return Ok(Vec::new());
        }
        let output = run(
            &cli,
            &["list", "items", "--search", term, "--nointeraction"],
            &[(SESSION_VAR, session.expose_secret())],
            cli.limits().call_timeout,
        )?;
        drop(session);
        if !output.status.success() {
            return Err(self.session_call_failure(epoch, "bw list items", &output));
        }
        let listed: Vec<ListedItem> =
            serde_json::from_slice(&output.stdout).map_err(|_| unreadable("bw list items"))?;
        drop(output);
        self.check_epoch(epoch)?;
        let mut items: Vec<(String, ExternalItem)> = listed
            .into_iter()
            .filter(ListedItem::is_login)
            .filter_map(|listed| {
                let id = listed.uuid()?;
                let title = listed.name.unwrap_or_default();
                let (username, uris) = match listed.login {
                    Some(login) => (login.username.filter(|name| !name.is_empty()), login.uris),
                    None => (None, None),
                };
                let details = item::details(uris, listed.fields);
                Some((
                    title.to_lowercase(),
                    ExternalItem {
                        id,
                        title,
                        username,
                        host: details.host,
                        fields: details.fields,
                    },
                ))
            })
            .collect();
        items.sort_by(|(a, x), (b, y)| a.cmp(b).then(x.id.cmp(&y.id)));
        Ok(items
            .into_iter()
            .take(limit)
            .map(|(_, item)| item)
            .collect())
    }
}

enum CliStatus {
    Unlocked,
    Locked,
    Unauthenticated,
}

impl fmt::Display for RunError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Spawn(kind) => write!(f, "could not start bw ({kind})"),
            Self::Timeout => f.write_str("bw did not answer in time"),
            Self::StdoutTooLarge => f.write_str("bw printed more output than allowed"),
            Self::Io(kind) => write!(f, "could not read from bw ({kind})"),
        }
    }
}

fn run(
    cli: &Cli,
    args: &[&str],
    secrets: &[(&str, &str)],
    timeout: std::time::Duration,
) -> Result<Output, SourceError> {
    cli.run(args, secrets, timeout).map_err(source_error)
}

fn source_error(error: RunError) -> SourceError {
    match error {
        RunError::Timeout => SourceError::Timeout,
        other => SourceError::Unavailable(other.to_string()),
    }
}

/// A failure the source does not recognise. Stderr is never logged or shown: it may echo a
/// secret. The exit code is.
fn failed(call: &str, output: &Output) -> SourceError {
    let code = output
        .status
        .code()
        .map_or_else(|| "a signal".to_owned(), |code| format!("exit code {code}"));
    SourceError::Unavailable(format!("{call} failed ({code})"))
}

fn unreadable(call: &str) -> SourceError {
    SourceError::Unavailable(format!("{call} printed output Transitus could not read"))
}

fn refused_reason(version: &str) -> String {
    format!("Bitwarden CLI {version} is a compromised release; install a later version")
}

fn search_reason(refusal: SearchRefusal) -> String {
    match refusal {
        SearchRefusal::TooLong => {
            format!("the search text is longer than {MAX_SEARCH_CHARS} characters")
        }
        SearchRefusal::ControlCharacter => "the search text holds a control character".to_owned(),
        SearchRefusal::LeadingDash => "the search text cannot start with '-'".to_owned(),
    }
}

fn unavailable_state(error: SourceError) -> SourceState {
    match error {
        SourceError::Unavailable(reason) => SourceState::Unavailable(reason),
        other => SourceState::Unavailable(other.to_string()),
    }
}

fn copy_secret(secret: &Secret<String>) -> Secret<String> {
    Secret::new(secret.expose_secret().clone())
}

fn is_executable(path: &Path) -> bool {
    let Ok(metadata) = path.metadata() else {
        return false;
    };
    if !metadata.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        metadata.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}
