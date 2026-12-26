//! Runs without a GUI: the API over the store directly, a lock that serializes headless runs on
//! one store, and the temporary local API a headless Python run talks to.

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use transitus_core::broadcast::SendTarget;
use transitus_core::logging::Secret;
use transitus_core::model::{
    ButtonBarId, CredentialRef, ScriptIdentity, ScriptSecretName, SessionId,
};
use transitus_core::profiles::protocol::TagCredentials;
use transitus_core::storage::{FileLock, LockError, ensure_private_dir};
use transitus_script::api::{
    Api, ApiError, BroadcastCaller, CallOrigin, ErrorKind, ExportJob, ExportWritten, Host,
    HostFuture, ImportJob, ImportReport, ProfileValidators, ScreenText, ScriptSecretAccess,
    SendResult, TabId, TabInfo, VaultMatch, VaultMatchReason, WaitMatch, WaitPattern,
};
use transitus_script::python::{PythonConfig, PythonRunner};
use transitus_script::rpc::{
    Authenticator, BearerToken, Endpoint, LocalApiState, RpcHandle, RpcServer,
};
use transitus_ssh::profile::AlgorithmValidator;
use transitus_term::stored_rules::HighlightValidator;
use transitus_vault::{EntryKind, LabelMatch, LabelOutcome, Vault, VaultError};

use crate::entry_scripts::EntryScripts;
use crate::exit::{Exit, Failure};
use crate::export::ScriptExport;
use crate::import::{RunningApp, ScriptImport};
use crate::script_secrets::{ScriptSecretCall, ScriptSecretDenial, ScriptSecretOutcome};
use crate::vault_cmd::{EntryReadError, UnattendedVault, Unavailable};
use crate::vault_tags::VaultTagWrite;

/// The live side of a headless run. There is no GUI: no tab is open (tab operations fail with
/// `NotFound`, as for any closed tab) and nothing can connect. The vault is the one the run's
/// account opens with its unattended key ([`UnattendedVault`]): listing entry ids only opens
/// it, and the first password, username or script secret a script asks for unlocks it. Without
/// unattended unlock every vault call fails with the reason; a host built without a vault has
/// none. Script secret reads, writes and refusals go to the vault's audit log, and so do the
/// external source unlocks and link reads a password of a link entry needs.
#[derive(Default)]
pub struct HeadlessHost {
    vault: Option<Arc<UnattendedVault>>,
    export: Option<ScriptExport>,
    import: Option<HeadlessImport>,
}

/// What `import.apply` may do in a headless run.
#[derive(Clone)]
struct HeadlessImport {
    import: ScriptImport,
    /// The run was started with `--allow-import`.
    apply: bool,
    /// Where a running Transitus would answer; it would undo imported settings from memory.
    app: Option<Endpoint>,
}

impl HeadlessImport {
    /// Fails unless `job` may go ahead: a preview always may, an apply only with the run's
    /// `--allow-import`, and its settings only while no Transitus runs on the same store.
    async fn admit(&self, job: &ImportJob) -> Result<(), ApiError> {
        if !job.applies() {
            return Ok(());
        }
        if !self.apply {
            return Err(ApiError::denied(
                "a headless run applies an import only when `transitus-cli run-script` was \
                 started with --allow-import; without it import.apply only previews",
            ));
        }
        if job.apply_settings
            && let Some(app) = &self.app
            && RunningApp(app).is_running().await
        {
            return Err(ApiError::new(
                ErrorKind::Unavailable,
                "Transitus is running and would overwrite imported settings from memory; run the \
                 script in Transitus, or import without apply_settings",
            ));
        }
        Ok(())
    }
}

impl HeadlessHost {
    /// A host whose vault calls go to `vault`.
    pub fn with_vault(vault: Arc<UnattendedVault>) -> Self {
        Self {
            vault: Some(vault),
            ..Self::default()
        }
    }

    /// This host writing the exports of `export.write` with `export`; without it the call is
    /// unavailable.
    #[must_use]
    pub fn with_export(mut self, export: ScriptExport) -> Self {
        self.export = Some(export);
        self
    }

    /// This host reading the files of `import.apply` with `import`; without it the call is
    /// unavailable. `apply` is the run's `--allow-import`: without it the call only previews.
    /// `app` is the endpoint of a Transitus on the same store, looked for before settings are
    /// applied.
    #[must_use]
    pub fn with_import(mut self, import: ScriptImport, apply: bool, app: Option<Endpoint>) -> Self {
        self.import = Some(HeadlessImport { import, apply, app });
        self
    }

    fn no_gui(what: &str) -> ApiError {
        ApiError::new(
            ErrorKind::Unavailable,
            format!("{what} needs a running Transitus; this run is headless"),
        )
    }

    fn failed<T: Send + 'static>(err: ApiError) -> HostFuture<'static, T> {
        Box::pin(async move { Err(err) })
    }

    fn no_tab<T: Send + 'static>(tab: TabId) -> HostFuture<'static, T> {
        Self::failed(ApiError::not_found(format!(
            "no tab {} is open in a headless run",
            tab.0
        )))
    }

    fn vault(&self) -> Result<&UnattendedVault, ApiError> {
        self.vault
            .as_deref()
            .ok_or_else(|| Self::no_gui("the vault"))
    }

    fn unavailable(reason: &Unavailable) -> ApiError {
        ApiError::new(ErrorKind::Unavailable, reason.message())
    }

    /// The password of entry `id`, mapped like the window's host maps it. A link's password is
    /// read from its external source with the vault's mutex released (blocking: the source may
    /// run a program).
    fn password(vault: &UnattendedVault, id: CredentialRef) -> Result<Secret<String>, ApiError> {
        match vault.read_entry(id) {
            Ok(entry) => match entry.kind {
                EntryKind::Password(password) => Ok(password),
                EntryKind::SshKey { .. } | EntryKind::KeyFileRef(_) => {
                    Err(ApiError::invalid("the vault entry is not a password"))
                }
            },
            Err(EntryReadError::Vault(reason)) => Err(Self::unavailable(&reason)),
            Err(EntryReadError::Entry(VaultError::EntryNotFound(_))) => {
                Err(ApiError::not_found("the vault entry does not exist"))
            }
            Err(EntryReadError::Entry(_)) => Err(ApiError::new(
                ErrorKind::Unavailable,
                "the vault is locked or cannot be read",
            )),
            Err(EntryReadError::External(reason)) => {
                Err(ApiError::new(ErrorKind::Unavailable, reason))
            }
        }
    }

    /// The value of the script secret `call` names, read with the unattended key. A read and a
    /// refusal of the allowed list are written to the audit log; a value whose audit line cannot
    /// be written is not returned.
    fn read_script_secret(
        &self,
        origin: &CallOrigin,
        call: &ScriptSecretCall<'_>,
    ) -> Result<Secret<String>, ApiError> {
        let vault = self.vault()?;
        let read = vault
            .with_unlocked(|unlocked| call.get(unlocked))
            .map_err(|reason| Self::unavailable(&reason))?;
        if let Some(outcome) = call.outcome(&read) {
            vault
                .record_script_secret(origin.label(), call, outcome)
                .map_err(|err| {
                    Self::unaudited(format!(
                        "the vault audit log cannot be written, so the script secret is not \
                         read: {err}"
                    ))
                })?;
        }
        read.map_err(|err| ScriptSecretCall::api_error(&err))
    }

    /// Stores `value` under the script secret `call` names, with the unattended key; audited
    /// like a read. A write whose audit line cannot be written has still happened; the call
    /// fails and says the line is missing.
    fn write_script_secret(
        &self,
        origin: &CallOrigin,
        call: &ScriptSecretCall<'_>,
        value: Secret<String>,
    ) -> Result<bool, ApiError> {
        let vault = self.vault()?;
        let written = vault
            .with_unlocked_mut(|unlocked| call.set(unlocked, value))
            .map_err(|reason| Self::unavailable(&reason))?;
        if let Some(outcome) = call.outcome(&written) {
            vault
                .record_script_secret(origin.label(), call, outcome)
                .map_err(|err| {
                    Self::unaudited(format!(
                        "the vault audit log cannot be written after the script secret write: \
                         {err}"
                    ))
                })?;
        }
        written.map_err(|err| ScriptSecretCall::api_error(&err))
    }

    fn unaudited(message: String) -> ApiError {
        ApiError::new(ErrorKind::Unavailable, message)
    }

    /// The tagged entries a session's unset credential resolves by, as the window reads them:
    /// none without a vault, unknown when the vault cannot be unlocked or read.
    fn tag_credentials(&self) -> TagCredentials {
        let Some(vault) = self.vault().ok().filter(|vault| !vault.is_missing()) else {
            return TagCredentials::none();
        };
        vault
            .with_unlocked(Vault::tag_credentials)
            .ok()
            .and_then(Result::ok)
            .unwrap_or_else(TagCredentials::unknown)
    }

    /// The usernames of `ids`; none when the vault cannot be unlocked, like a locked vault in
    /// the window.
    fn usernames(&self, ids: &[CredentialRef]) -> HashMap<CredentialRef, String> {
        let Ok(vault) = self.vault() else {
            return HashMap::new();
        };
        vault
            .with_unlocked(|vault| vault.list_summaries().unwrap_or_default())
            .unwrap_or_default()
            .into_iter()
            .filter(|summary| ids.contains(&summary.id))
            .filter_map(|summary| Some((summary.id, summary.username?)))
            .collect()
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
        Self::failed(Self::no_gui("connecting a session"))
    }

    fn disconnect(&self, tab: TabId) -> HostFuture<'_, ()> {
        Self::no_tab(tab)
    }

    fn send(&self, tab: TabId, _bytes: Vec<u8>) -> HostFuture<'_, SendResult> {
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

    fn broadcast(
        &self,
        _target: SendTarget<TabId>,
        _bytes: Vec<u8>,
        _caller: BroadcastCaller,
    ) -> HostFuture<'_, Vec<TabId>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn invoke_button(&self, tab: TabId, _bar: ButtonBarId, _index: u32) -> HostFuture<'_, ()> {
        Self::no_tab(tab)
    }

    fn vault_entries(&self) -> HostFuture<'_, Vec<CredentialRef>> {
        let entries = self
            .vault()
            .and_then(|vault| vault.entries().map_err(|reason| Self::unavailable(&reason)));
        Box::pin(async move { entries })
    }

    fn vault_usernames(
        &self,
        ids: Vec<CredentialRef>,
    ) -> HostFuture<'_, HashMap<CredentialRef, String>> {
        let names = self.usernames(&ids);
        Box::pin(async move { Ok(names) })
    }

    fn vault_tag_credentials(&self) -> HostFuture<'_, TagCredentials> {
        let tagged = self.tag_credentials();
        Box::pin(async move { Ok(tagged) })
    }

    fn vault_find(&self, labels: Vec<String>) -> HostFuture<'_, Vec<VaultMatch>> {
        let found = self
            .vault()
            .ok()
            .and_then(|vault| vault.with_unlocked(|vault| vault.find_labels(&labels)).ok())
            .and_then(Result::ok);
        let matches = match found {
            Some(found) => vault_matches(found),
            None => labels.into_iter().map(VaultMatch::unavailable).collect(),
        };
        Box::pin(async move { Ok(matches) })
    }

    /// Reads the allowed scripts with the unattended key; never asks for an unlock.
    fn check_vault_entries(
        &self,
        origin: CallOrigin,
        ids: Vec<CredentialRef>,
    ) -> HostFuture<'_, ()> {
        let checked = self.vault().and_then(|vault| {
            vault
                .with_unlocked(|unlocked| {
                    ids.iter().try_for_each(|id| {
                        EntryScripts::check(origin.script(), unlocked.allowed_scripts(*id))
                    })
                })
                .map_err(|reason| Self::unavailable(&reason))?
        });
        Box::pin(async move { checked })
    }

    /// Writes with the unattended key; the unlock it may need is audited like every unattended
    /// unlock, the write itself changes no secret and is not.
    fn set_vault_tags(
        &self,
        _origin: CallOrigin,
        id: CredentialRef,
        tags: Vec<String>,
    ) -> HostFuture<'_, ()> {
        let write = VaultTagWrite { id, tags: &tags };
        let written = self.vault().and_then(|vault| {
            vault
                .with_unlocked_mut(|unlocked| write.apply(unlocked))
                .map_err(|reason| Self::unavailable(&reason))?
                .map_err(|err| VaultTagWrite::api_error(&err))
        });
        Box::pin(async move { written })
    }

    fn export_write(&self, _origin: CallOrigin, job: ExportJob) -> HostFuture<'_, ExportWritten> {
        let Some(export) = self.export.clone() else {
            return Self::failed(Self::no_gui("an export"));
        };
        Box::pin(async move {
            tokio::task::spawn_blocking(move || export.write(&job))
                .await
                .map_err(|_| ApiError::new(ErrorKind::Unavailable, "the export was interrupted"))?
        })
    }

    fn import_apply(&self, _origin: CallOrigin, job: ImportJob) -> HostFuture<'_, ImportReport> {
        let Some(headless) = self.import.clone() else {
            return Self::failed(Self::no_gui("an import"));
        };
        Box::pin(async move {
            headless.admit(&job).await?;
            let import = headless.import;
            let saved = self.vault_entries().await.ok();
            tokio::task::spawn_blocking(move || {
                let staged = import.stage(&job, saved.as_deref())?;
                if job.applies() {
                    import.apply(staged).map(|imported| imported.report)
                } else {
                    Ok(staged.into_report())
                }
            })
            .await
            .map_err(|_| ApiError::new(ErrorKind::Unavailable, "the import was interrupted"))?
        })
    }

    /// Never asks for an unlock, whoever the caller is: a headless run has no dialog. An entry
    /// that lists the scripts allowed to read it is refused to every caller whose script is not
    /// listed, before anything is read, as the window does.
    fn resolve_password(
        &self,
        origin: CallOrigin,
        id: CredentialRef,
    ) -> HostFuture<'_, Secret<String>> {
        let Some(vault) = self.vault.clone() else {
            return Self::failed(Self::no_gui("the vault"));
        };
        Box::pin(async move {
            tokio::task::spawn_blocking(move || {
                let allowed = vault
                    .with_unlocked(|unlocked| unlocked.allowed_scripts(id))
                    .map_err(|reason| Self::unavailable(&reason))?;
                EntryScripts::check(origin.script(), allowed)?;
                Self::password(&vault, id)
            })
            .await
            .map_err(|_| ApiError::new(ErrorKind::Unavailable, "the vault read was interrupted"))?
        })
    }

    fn script_secret(
        &self,
        origin: CallOrigin,
        script: ScriptIdentity,
        name: ScriptSecretName,
    ) -> HostFuture<'_, Secret<String>> {
        let value = self.read_script_secret(&origin, &ScriptSecretCall::read(&script, &name));
        Box::pin(async move { value })
    }

    fn set_script_secret(
        &self,
        origin: CallOrigin,
        script: ScriptIdentity,
        name: ScriptSecretName,
        value: Secret<String>,
    ) -> HostFuture<'_, bool> {
        let created =
            self.write_script_secret(&origin, &ScriptSecretCall::write(&script, &name), value);
        Box::pin(async move { created })
    }

    fn script_secret_unlisted(
        &self,
        origin: &CallOrigin,
        script: &ScriptIdentity,
        name: &ScriptSecretName,
        access: ScriptSecretAccess,
    ) {
        let Some(vault) = &self.vault else {
            return;
        };
        let call = ScriptSecretCall {
            script,
            name,
            access,
        };
        let denied = ScriptSecretOutcome::Denied(ScriptSecretDenial::NotListed);
        vault.warn_if_lost(vault.record_script_secret(origin.label(), &call, denied));
    }
}

/// The `vault.find` answers for what the vault found, in the order asked.
pub fn vault_matches(found: Vec<LabelMatch>) -> Vec<VaultMatch> {
    found
        .into_iter()
        .map(|found| match found.outcome {
            LabelOutcome::Found(id) => VaultMatch::found(found.label, id),
            LabelOutcome::Missing => VaultMatch::unmatched(found.label, VaultMatchReason::Missing),
            LabelOutcome::Ambiguous => {
                VaultMatch::unmatched(found.label, VaultMatchReason::Ambiguous)
            }
            LabelOutcome::Unavailable => VaultMatch::unavailable(found.label),
        })
        .collect()
}

/// Serializes headless runs on one store: held for the whole run on `<data>/cli/.lock` with
/// The [`FileLock`]. It does not block the GUI. Every single store write already takes the
/// store's own lock, which the GUI and a headless run share, so neither can corrupt the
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

/// A local API server for one headless Python run, so the out-of-process runner has an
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
                Arc::new(HeadlessHost::default()),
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

    /// One keyring entry in memory.
    #[derive(Clone, Default)]
    struct OneEntry(Arc<std::sync::Mutex<Option<Vec<u8>>>>);

    impl transitus_vault::KeyringStore for OneEntry {
        fn get(&self, _: &str, _: &str) -> transitus_vault::Result<Option<Secret<Vec<u8>>>> {
            Ok(self.0.lock().expect("lock").clone().map(Secret::new))
        }

        fn set(&self, _: &str, _: &str, secret: &[u8]) -> transitus_vault::Result<()> {
            *self.0.lock().expect("lock") = Some(secret.to_vec());
            Ok(())
        }

        fn delete(&self, _: &str, _: &str) -> transitus_vault::Result<()> {
            *self.0.lock().expect("lock") = None;
            Ok(())
        }
    }

    /// Fails the test if anything asks for a key, which only an unlock does.
    struct NoUnlock;

    impl crate::environment::KeySources for NoUnlock {
        fn unattended(&self, _: uuid::Uuid) -> transitus_vault::UnattendedKeyringKek {
            panic!("the vault was unlocked")
        }

        fn interactive_keyring(&self, _: uuid::Uuid) -> transitus_vault::KeyringKek {
            panic!("the vault was unlocked")
        }
    }

    /// A headless Python run reaches the vault only through this private local API, which has
    /// no method that reads a secret: it can list entry ids, and nothing it serves unlocks.
    #[test]
    fn the_local_api_of_a_headless_python_run_never_unlocks_the_vault() {
        use transitus_script::rpc::{RpcClient, Scope};
        use transitus_vault::{MasterPasswordKek, UnattendedKeyringKek, Vault, VaultEntry};

        let dir = tempfile::tempdir().expect("tempdir");
        let data = dir.path().join("data");
        let kek = MasterPasswordKek::for_tests(Secret::new("master".to_owned())).expect("kek");
        let mut vault = Vault::create(&data.join("vault"), &kek).expect("create");
        let entry = VaultEntry::new(EntryKind::Password(Secret::new("s3cret".to_owned())));
        vault.put_entry(&entry).expect("put");
        let key = UnattendedKeyringKek::with_store(Box::new(OneEntry::default()), vault.id());
        key.provision().expect("provision");
        vault.enroll(&key).expect("enroll");
        vault.lock();
        let unattended = Arc::new(UnattendedVault::new(data.join("vault"), Arc::new(NoUnlock)));
        let api = Arc::new(
            Api::open(
                &data,
                transitus_core::settings::LockedFields::default(),
                Arc::new(HeadlessHost::with_vault(unattended.clone())),
            )
            .expect("api"),
        );
        let runtime = crate::runtime().expect("runtime");
        let server = TransientApi::start(api, LocalApiState::Enabled, &runtime).expect("server");
        let token = server
            .auth
            .issue_scoped(&Scope::ALL, Duration::from_secs(60))
            .expect("token");

        let (listed, resolved) = runtime.block_on(async {
            let mut client = RpcClient::connect(&server.endpoint, token.expose())
                .await
                .expect("connect");
            let listed = client.call("vault.list", serde_json::Value::Null).await;
            let resolved = client
                .call("vault.resolve", serde_json::json!({ "id": entry.id }))
                .await;
            (listed, resolved)
        });
        server.stop(&runtime);

        let listed = listed.expect("ids are listed");
        assert_eq!(listed[0]["id"], serde_json::json!(entry.id));
        assert!(resolved.is_err(), "no secret method: {resolved:?}");
        assert!(!unattended.lock(), "nothing unlocked the vault");
    }

    /// Unlocks with the one provisioned keyring entry.
    struct Provisioned(OneEntry);

    impl crate::environment::KeySources for Provisioned {
        fn unattended(&self, vault_id: uuid::Uuid) -> transitus_vault::UnattendedKeyringKek {
            transitus_vault::UnattendedKeyringKek::with_store(Box::new(self.0.clone()), vault_id)
        }

        fn interactive_keyring(&self, _: uuid::Uuid) -> transitus_vault::KeyringKek {
            panic!("only the unattended key opens the vault")
        }
    }

    /// A vault with one password entry that lists `allowed` as its allowed scripts, opened by the
    /// host with the unattended key.
    fn host_with_allowed(
        allowed: &[ScriptIdentity],
    ) -> (HeadlessHost, CredentialRef, tempfile::TempDir) {
        use transitus_vault::{MasterPasswordKek, UnattendedKeyringKek, Vault, VaultEntry};

        let dir = tempfile::tempdir().expect("tempdir");
        let data = dir.path().join("data");
        let kek = MasterPasswordKek::for_tests(Secret::new("master".to_owned())).expect("kek");
        let mut vault = Vault::create(&data.join("vault"), &kek).expect("create");
        let entry = VaultEntry::new(EntryKind::Password(Secret::new("s3cret".to_owned())));
        vault.put_entry(&entry).expect("put");
        let id = entry.id;
        vault.set_allowed_scripts(id, allowed).expect("allowed");
        let store = OneEntry::default();
        let key = UnattendedKeyringKek::with_store(Box::new(store.clone()), vault.id());
        key.provision().expect("provision");
        vault.enroll(&key).expect("enroll");
        vault.lock();
        let unattended = UnattendedVault::new(data.join("vault"), Arc::new(Provisioned(store)));
        (HeadlessHost::with_vault(Arc::new(unattended)), id, dir)
    }

    /// Creates a session with the login `id` over `host`, as a run of `script` that may assign
    /// any entry.
    fn save_login(
        host: HeadlessHost,
        id: CredentialRef,
        script: &str,
    ) -> Result<serde_json::Value, ApiError> {
        use transitus_script::api::{CancelToken, CredentialAccess, Request};

        let store = tempfile::tempdir().expect("tempdir");
        let api = Api::open(
            store.path(),
            transitus_core::settings::LockedFields::default(),
            Arc::new(host),
        )
        .expect("api");
        let origin = CallOrigin::new("job.lua", true)
            .with_script(Some(ScriptIdentity::parse(script).expect("identity")))
            .with_credential_access(CredentialAccess::limited([], true));
        let request = Request::from_json(
            "sessions.create",
            serde_json::json!({ "name": "s", "protocol": {
                "protocol": "Ssh", "host": "h", "credential": id } }),
        )
        .expect("request");
        let saved = crate::runtime().expect("runtime").block_on(api.call_as(
            request,
            &origin,
            &CancelToken::new(),
        ));
        let stored = api.store().sessions(None).expect("sessions").len();
        assert_eq!(stored, usize::from(saved.is_ok()));
        saved
    }

    #[test]
    fn headless_without_unattended_unlock_is_unavailable() {
        use transitus_vault::{MasterPasswordKek, Vault, VaultEntry};

        let dir = tempfile::tempdir().expect("tempdir");
        let kek = MasterPasswordKek::for_tests(Secret::new("master".to_owned())).expect("kek");
        let mut vault = Vault::create(dir.path(), &kek).expect("create");
        let entry = VaultEntry::new(EntryKind::Password(Secret::new("s3cret".to_owned())));
        vault.put_entry(&entry).expect("put");
        vault.lock();
        let unattended = UnattendedVault::new(
            dir.path().to_owned(),
            Arc::new(Provisioned(OneEntry::default())),
        );
        let host = HeadlessHost::with_vault(Arc::new(unattended));

        let err = save_login(host, entry.id, "network/sync.lua").expect_err("locked");

        assert_eq!(err.kind, ErrorKind::Unavailable, "{err}");
    }

    #[test]
    fn a_headless_run_saves_a_login_only_for_a_script_on_the_entrys_allowed_list() {
        for (script, saves) in [("network/sync.lua", true), ("network/other.lua", false)] {
            let listed = ScriptIdentity::parse("network/sync.lua").expect("identity");
            let (host, id, _dir) = host_with_allowed(&[listed]);

            let saved = save_login(host, id, script);

            match saved {
                Ok(_) => assert!(saves, "{script}"),
                Err(err) => {
                    assert!(!saves, "{script}: {err}");
                    assert_eq!(err.kind, ErrorKind::PermissionDenied);
                }
            }
        }
    }

    fn password_for(
        host: &HeadlessHost,
        id: CredentialRef,
        script: Option<&str>,
    ) -> Result<Secret<String>, ApiError> {
        let origin = CallOrigin::new("job.lua", false);
        let origin = match script {
            Some(script) => {
                origin.with_script(Some(ScriptIdentity::parse(script).expect("identity")))
            }
            None => origin,
        };
        crate::runtime()
            .expect("runtime")
            .block_on(host.resolve_password(origin, id))
    }

    #[test]
    fn a_headless_run_reads_an_entry_only_for_a_script_on_its_allowed_list() {
        let listed = ScriptIdentity::parse("network/sync.lua").expect("identity");
        let (host, id, _dir) = host_with_allowed(&[listed]);

        let allowed = password_for(&host, id, Some("network/sync.lua")).expect("listed");
        let other = password_for(&host, id, Some("network/other.lua")).expect_err("not listed");
        let anonymous = password_for(&host, id, None).expect_err("no identity");

        assert_eq!(allowed.expose_secret(), "s3cret");
        for err in [other, anonymous] {
            assert_eq!(err.kind, ErrorKind::PermissionDenied);
            assert!(err.message.contains("allows only the scripts"), "{err}");
        }
    }

    #[test]
    fn a_headless_run_reads_an_entry_without_an_allowed_list_for_any_script() {
        let (host, id, _dir) = host_with_allowed(&[]);

        for script in [Some("network/any.lua"), None] {
            let password = password_for(&host, id, script).expect("no list");
            assert_eq!(password.expose_secret(), "s3cret");
        }
    }

    /// A headless run resolves a session's unset credential by tag like the window: the tagged
    /// entry the vault holds is picked, and a host without a vault knows none.
    #[test]
    fn a_headless_host_picks_the_tag_credential_like_the_window() {
        use transitus_vault::{MasterPasswordKek, UnattendedKeyringKek, Vault, VaultEntry};

        let dir = tempfile::tempdir().expect("tempdir");
        let data = dir.path().join("data");
        let kek = MasterPasswordKek::for_tests(Secret::new("master".to_owned())).expect("kek");
        let mut vault = Vault::create(&data.join("vault"), &kek).expect("create");
        let tagged = VaultEntry::new(EntryKind::Password(Secret::new("pw".to_owned())))
            .with_label("lab login")
            .expect("label")
            .with_tags(["lab"])
            .expect("tags");
        let untagged = VaultEntry::new(EntryKind::Password(Secret::new("other".to_owned())));
        vault.put_entry(&tagged).expect("put");
        vault.put_entry(&untagged).expect("put");
        let store = OneEntry::default();
        let key = UnattendedKeyringKek::with_store(Box::new(store.clone()), vault.id());
        key.provision().expect("provision");
        vault.enroll(&key).expect("enroll");
        vault.lock();
        let unattended = UnattendedVault::new(data.join("vault"), Arc::new(Provisioned(store)));
        let host = HeadlessHost::with_vault(Arc::new(unattended));
        let runtime = crate::runtime().expect("runtime");

        let known = runtime
            .block_on(host.vault_tag_credentials())
            .expect("tags");
        let session_tags = ["lab".to_owned()];
        let pick = known.pick(&session_tags).expect("the lab credential");
        assert_eq!(pick.item.id, tagged.id);
        assert!(known.pick(&["prod".to_owned()]).is_none());

        let without = runtime
            .block_on(HeadlessHost::default().vault_tag_credentials())
            .expect("tags");
        assert!(without.is_known() && without.iter().next().is_none());
    }

    #[test]
    fn a_folder_without_a_vault_has_no_tag_credentials_and_a_vault_that_cannot_be_opened_unknown_ones()
     {
        let dir = tempfile::tempdir().expect("tempdir");
        let tags = || {
            let vault = UnattendedVault::new(dir.path().to_owned(), Arc::new(NoUnlock));
            HeadlessHost::with_vault(Arc::new(vault)).tag_credentials()
        };

        assert_eq!(tags(), TagCredentials::none());
        for broken in ["not a vault file", "schema_version = 99\n"] {
            std::fs::write(dir.path().join(transitus_vault::VAULT_FILE), broken).expect("write");
            assert_eq!(tags(), TagCredentials::unknown(), "{broken}");
        }
    }
}
