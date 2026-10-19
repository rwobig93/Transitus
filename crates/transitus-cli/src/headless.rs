//! Runs without a GUI: the API over the store directly, a lock that serializes headless runs on
//! one store, and the temporary local API a headless Python run talks to.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use transitus_core::broadcast::SendTarget;
use transitus_core::logging::Secret;
use transitus_core::model::{ButtonBarId, CredentialRef, SessionId};
use transitus_core::storage::{FileLock, LockError, ensure_private_dir};
use transitus_script::api::{
    Api, ApiError, ErrorKind, Host, HostFuture, ProfileValidators, ScreenText, TabId, TabInfo,
    WaitMatch, WaitPattern,
};
use transitus_script::python::{PythonConfig, PythonRunner};
use transitus_script::rpc::{
    Authenticator, BearerToken, Endpoint, LocalApiState, RpcHandle, RpcServer,
};
use transitus_ssh::profile::AlgorithmValidator;
use transitus_term::stored_rules::HighlightValidator;

use crate::exit::{Exit, Failure};

/// The live side of a headless run. There is no GUI: no tab is open (tab operations fail with
/// `NotFound`, as for any closed tab), nothing can connect, and the vault is not open.
pub struct HeadlessHost;

impl HeadlessHost {
    fn no_gui<T: Send + 'static>(what: &str) -> HostFuture<'static, T> {
        let message = format!("{what} needs a running Transitus; this run is headless");
        Box::pin(async move { Err(ApiError::new(ErrorKind::Unavailable, message)) })
    }

    fn no_tab<T: Send + 'static>(tab: TabId) -> HostFuture<'static, T> {
        let message = format!("no tab {} is open in a headless run", tab.0);
        Box::pin(async move { Err(ApiError::not_found(message)) })
    }
}

impl Host for HeadlessHost {
    fn profile_validators(&self) -> ProfileValidators {
        ProfileValidators::default()
            .with_highlight(HighlightValidator)
            .with_ssh_config(AlgorithmValidator)
    }

    fn tabs(&self) -> HostFuture<'_, Vec<TabInfo>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn connect(&self, _session: SessionId) -> HostFuture<'_, TabInfo> {
        Self::no_gui("connecting a session")
    }

    fn disconnect(&self, tab: TabId) -> HostFuture<'_, ()> {
        Self::no_tab(tab)
    }

    fn send(&self, tab: TabId, _bytes: Vec<u8>) -> HostFuture<'_, ()> {
        Self::no_tab(tab)
    }

    fn read_screen(&self, tab: TabId) -> HostFuture<'_, ScreenText> {
        Self::no_tab(tab)
    }

    fn read_scrollback(&self, tab: TabId, _lines: u32) -> HostFuture<'_, Vec<String>> {
        Self::no_tab(tab)
    }

    fn wait_for(&self, tab: TabId, _pattern: WaitPattern) -> HostFuture<'_, WaitMatch> {
        Self::no_tab(tab)
    }

    fn broadcast(&self, _target: SendTarget<TabId>, _bytes: Vec<u8>) -> HostFuture<'_, Vec<TabId>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn invoke_button(&self, tab: TabId, _bar: ButtonBarId, _index: u32) -> HostFuture<'_, ()> {
        Self::no_tab(tab)
    }

    fn vault_entries(&self) -> HostFuture<'_, Vec<CredentialRef>> {
        Self::no_gui("the vault")
    }

    fn vault_usernames(
        &self,
        _ids: Vec<CredentialRef>,
    ) -> HostFuture<'_, std::collections::HashMap<CredentialRef, String>> {
        Box::pin(async { Ok(Default::default()) })
    }

    fn resolve_password(&self, _id: CredentialRef) -> HostFuture<'_, Secret<String>> {
        Self::no_gui("the vault")
    }
}

/// Serializes headless runs on one store: held for the whole run on `<data>/cli/.lock` with
/// 2-2's [`FileLock`]. It does not block the GUI. Every single store write already takes the
/// store's own 2-2 lock, which the GUI and a headless run share, so neither can corrupt the
/// other's files, and the GUI's store watcher shows a headless run's changes.
pub struct StoreLock {
    _lock: FileLock,
}

impl StoreLock {
    /// The folder under the data directory holding the lock file.
    pub const DIR: &'static str = "cli";

    /// Takes the lock, waiting up to `wait` for another headless run to finish.
    pub fn acquire(data_dir: &Path, wait: Duration) -> Result<Self, Failure> {
        let dir = data_dir.join(Self::DIR);
        ensure_private_dir(&dir).map_err(|err| {
            Failure::internal(format!("{} cannot be created: {err}", dir.display()))
        })?;
        match FileLock::acquire_timeout(&dir, wait) {
            Ok(lock) => Ok(Self { _lock: lock }),
            Err(LockError::TimedOut(..)) => Err(Failure::new(
                Exit::StoreBusy,
                format!(
                    "another headless run is using the store in {}; try again later or pass \
                     --lock-wait",
                    data_dir.display()
                ),
            )),
            Err(err) => Err(Failure::internal(err.to_string())),
        }
    }
}

/// A local API server for one headless Python run, so the out-of-process runner (8-7) has an
/// endpoint to call. It is private to the run: a fresh endpoint (a random pipe name on Windows;
/// a new 0700 directory on Unix) and a fresh owner token that never leaves this process; the
/// Python child only gets the scoped token the runner issues. It starts only if the settings
/// and the administrator policy allow the local API, like the GUI's.
pub struct TransientApi {
    handle: Option<RpcHandle>,
    auth: Arc<Authenticator>,
    endpoint: Endpoint,
    #[cfg(unix)]
    _dir: tempfile::TempDir,
}

impl TransientApi {
    /// How long stopping may wait for connections to end.
    const STOP_TIMEOUT: Duration = Duration::from_secs(3);

    pub fn start(
        api: Arc<Api>,
        state: LocalApiState,
        runtime: &tokio::runtime::Runtime,
    ) -> Result<Self, Failure> {
        if !state.is_enabled() {
            return Err(refused(state));
        }
        let owner = BearerToken::generate().map_err(|err| Failure::internal(err.to_string()))?;
        let auth = Arc::new(Authenticator::new(owner));
        #[cfg(windows)]
        let endpoint = Endpoint::pipe(format!(
            r"\\.\pipe\transitus-cli-{}",
            uuid::Uuid::new_v4().simple()
        ));
        #[cfg(unix)]
        let dir = private_runtime_dir()?;
        #[cfg(unix)]
        let endpoint = Endpoint::in_runtime_dir(Some(dir.path().as_os_str()))
            .map_err(|err| Failure::internal(err.to_string()))?;
        let handle = {
            let _entered = runtime.enter();
            RpcServer::new(api, auth.clone())
                .start(state, &endpoint)
                .map_err(|err| {
                    Failure::internal(format!(
                        "the local API for the Python run did not start: {err}"
                    ))
                })?
        };
        Ok(Self {
            handle: Some(handle),
            auth,
            endpoint,
            #[cfg(unix)]
            _dir: dir,
        })
    }

    /// The Python runner of this server: scoped tokens from its authenticator, its endpoint.
    pub fn runner(&self, config: PythonConfig) -> PythonRunner {
        PythonRunner::new(config, self.auth.clone(), self.endpoint.clone())
    }

    /// Stops the server and waits for its endpoint to be released.
    pub fn stop(mut self, runtime: &tokio::runtime::Runtime) {
        if let Some(handle) = self.handle.take() {
            runtime.block_on(async {
                let _ = tokio::time::timeout(Self::STOP_TIMEOUT, handle.shutdown()).await;
            });
        }
    }
}

/// Why a run that needs the local API may not use it.
pub fn refused(state: LocalApiState) -> Failure {
    Failure::new(
        Exit::Refused,
        format!(
            "{state}; Python scripts reach Transitus only through the local API, so they cannot \
             run"
        ),
    )
}

/// A new owner-only directory for the socket: under `$XDG_RUNTIME_DIR` when it is set, else
/// in the temporary folder. A random name created by this process is not the well-known
/// per-user endpoint, so the shared temporary folder is safe for it.
#[cfg(unix)]
fn private_runtime_dir() -> Result<tempfile::TempDir, Failure> {
    let base = std::env::var_os("XDG_RUNTIME_DIR")
        .map(std::path::PathBuf::from)
        .filter(|dir| dir.is_absolute() && dir.is_dir())
        .unwrap_or_else(std::env::temp_dir);
    tempfile::Builder::new()
        .prefix("transitus-cli-")
        .tempdir_in(base)
        .map_err(|err| {
            Failure::internal(format!("no private folder for the local API socket: {err}"))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_second_lock_on_the_store_is_busy_until_the_first_is_released() {
        let dir = tempfile::tempdir().expect("tempdir");

        let first = StoreLock::acquire(dir.path(), Duration::ZERO).expect("first");
        let second = StoreLock::acquire(dir.path(), Duration::from_millis(50));

        assert_eq!(
            second.err().map(|failure| failure.exit),
            Some(Exit::StoreBusy)
        );
        drop(first);
        StoreLock::acquire(dir.path(), Duration::ZERO).expect("free again");
    }

    #[test]
    fn a_disabled_local_api_refuses_to_start() {
        let dir = tempfile::tempdir().expect("tempdir");
        let api = Arc::new(
            Api::open(
                dir.path(),
                transitus_core::settings::LockedFields::default(),
                Arc::new(HeadlessHost),
            )
            .expect("api"),
        );
        let runtime = crate::runtime().expect("runtime");

        for state in [
            LocalApiState::DisabledByUser,
            LocalApiState::DisabledByPolicy,
        ] {
            let failure = TransientApi::start(api.clone(), state, &runtime)
                .err()
                .expect("refused");
            assert_eq!(failure.exit, Exit::Refused);
            assert!(
                failure.message.contains("turned off"),
                "{}",
                failure.message
            );
        }
    }
}
