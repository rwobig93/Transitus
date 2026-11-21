//! The local JSON-RPC API server inside the GUI: one [`Authenticator`] for the app and
//! the server's start and stop as the settings and the admin policy decide.
//!
//! The server runs on iced's multi-thread Tokio runtime (`update` runs inside it, so
//! `tokio::spawn` works there); its calls reach the GUI through the same [`Api`] and host as
//! script runs. Failures never stop the app: they come back as a notice for the user.

use std::sync::Arc;
use std::time::Duration;

use transitus_core::settings::{EffectiveSettings, LockedFields};
use transitus_script::api::Api;
use transitus_script::rpc::{
    AuthError, Authenticator, BearerToken, Endpoint, KeyringTokenStore, LocalApiState, RpcError,
    RpcHandle, RpcServer,
};

use crate::strings;

/// How long stopping the server may wait for connections to end.
const STOP_TIMEOUT: Duration = Duration::from_secs(3);

type TokenSource = Box<dyn Fn() -> Result<BearerToken, AuthError>>;
type EndpointSource = Box<dyn Fn() -> Result<Endpoint, RpcError>>;

/// The server handle and the authenticator it checks tokens with.
pub struct LocalApi {
    token: TokenSource,
    endpoint: EndpointSource,
    auth: Option<Arc<Authenticator>>,
    handle: Option<RpcHandle>,
}

impl Default for LocalApi {
    fn default() -> Self {
        Self::new(
            Box::new(|| BearerToken::load_or_create(&KeyringTokenStore)),
            Box::new(Endpoint::for_current_user),
        )
    }
}

impl LocalApi {
    /// A server that takes its bearer token from `token` (the OS keyring in the app) and
    /// listens at `endpoint` (the current user's in the app).
    pub fn new(token: TokenSource, endpoint: EndpointSource) -> Self {
        Self {
            token,
            endpoint,
            auth: None,
            handle: None,
        }
    }

    /// The app-wide authenticator, once the first start loaded the bearer token. Scoped tokens
    /// for script runners and the CLI are issued from it.
    pub fn authenticator(&self) -> Option<Arc<Authenticator>> {
        self.auth.clone()
    }

    pub fn is_running(&self) -> bool {
        self.handle.is_some()
    }

    /// The authenticator and endpoint while the server runs, for the Python runner.
    pub fn served(&self) -> Option<(Arc<Authenticator>, Endpoint)> {
        let handle = self.handle.as_ref()?;
        Some((self.auth.clone()?, handle.endpoint().clone()))
    }

    /// Starts or stops the server to match the settings and the policy, and applies the user's
    /// choice on owner connections acting as a script to a running server too. Must run inside
    /// the Tokio runtime. Returns a notice for the user when the server could not start.
    pub fn sync(
        &mut self,
        api: Option<&Arc<Api>>,
        settings: &EffectiveSettings,
        locked: &LockedFields,
    ) -> Option<String> {
        let notice = self.serve(api, settings, locked);
        if let Some(auth) = &self.auth {
            auth.allow_owner_script_claims(settings.local_api_script_identities);
        }
        notice
    }

    fn serve(
        &mut self,
        api: Option<&Arc<Api>>,
        settings: &EffectiveSettings,
        locked: &LockedFields,
    ) -> Option<String> {
        if !LocalApiState::resolve(settings, locked).is_enabled() {
            self.stop_blocking();
            return None;
        }
        if self.is_running() {
            return None;
        }
        let Some(api) = api else {
            return Some(strings::LOCAL_API_NO_API.to_owned());
        };
        match self.start(api) {
            Ok(()) => None,
            Err(StartError::Running) => {
                tracing::warn!("another Transitus instance serves the local API");
                Some(strings::LOCAL_API_ALREADY_RUNNING.to_owned())
            }
            Err(StartError::Failed(reason)) => {
                tracing::warn!(%reason, "the local API did not start");
                Some(strings::local_api_failed(&reason))
            }
        }
    }

    fn start(&mut self, api: &Arc<Api>) -> Result<(), StartError> {
        let auth = match &self.auth {
            Some(auth) => auth.clone(),
            None => {
                let auth = Arc::new(Authenticator::new(
                    (self.token)().map_err(|err| StartError::Failed(err.to_string()))?,
                ));
                self.auth = Some(auth.clone());
                auth
            }
        };
        let endpoint = (self.endpoint)().map_err(|err| StartError::Failed(err.to_string()))?;
        let handle = RpcServer::new(api.clone(), auth)
            .start(LocalApiState::Enabled, &endpoint)
            .map_err(|err| match err {
                RpcError::AlreadyRunning(_) => StartError::Running,
                other => StartError::Failed(other.to_string()),
            })?;
        self.handle = Some(handle);
        Ok(())
    }

    /// Stops the server and waits until its endpoint is free. For the UI thread, which is
    /// inside the runtime but not in async code.
    pub fn stop_blocking(&mut self) {
        let Some(handle) = self.handle.take() else {
            return;
        };
        match tokio::runtime::Handle::try_current() {
            Ok(runtime) => {
                if runtime
                    .block_on(tokio::time::timeout(STOP_TIMEOUT, handle.shutdown()))
                    .is_err()
                {
                    tracing::warn!("the local API did not stop in time");
                }
            }
            Err(_) => drop(handle),
        }
    }
}

enum StartError {
    /// Another instance serves the endpoint.
    Running,
    Failed(String),
}

#[cfg(test)]
pub mod test_support {
    use transitus_core::settings::{AdminPolicy, UserSettings, resolve_settings};
    use transitus_script::rpc::Scope;

    use super::*;

    /// A private endpoint for one test, so tests never touch the per-user one.
    pub struct TestEndpoint {
        pub endpoint: Endpoint,
        _dir: tempfile::TempDir,
    }

    impl TestEndpoint {
        pub fn new() -> Self {
            let dir = tempfile::tempdir().expect("tempdir");
            #[cfg(windows)]
            let endpoint = Endpoint::pipe(format!(
                r"\\.\pipe\transitus-app-test-{}",
                uuid::Uuid::new_v4()
            ));
            #[cfg(unix)]
            let endpoint =
                Endpoint::in_runtime_dir(Some(dir.path().as_os_str())).expect("endpoint");
            Self {
                endpoint,
                _dir: dir,
            }
        }

        /// A server that listens here with a fresh token instead of the keyring.
        pub fn local_api(&self) -> LocalApi {
            let endpoint = self.endpoint.clone();
            LocalApi::new(
                Box::new(BearerToken::generate),
                Box::new(move || Ok(endpoint.clone())),
            )
        }
    }

    /// The runtime iced runs the app in: multi-thread, entered by the UI thread.
    pub fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Runtime::new().expect("runtime")
    }

    pub fn settings(enabled: bool, locked: bool) -> (EffectiveSettings, LockedFields) {
        let mut effective =
            resolve_settings(&AdminPolicy::default(), None, &UserSettings::default()).0;
        effective.local_api_enabled = enabled;
        let locked = LockedFields {
            local_api_enabled: locked,
            ..LockedFields::default()
        };
        (effective, locked)
    }

    /// A token with every scope, issued the way the runners will issue theirs.
    pub fn client_token(auth: &Authenticator) -> String {
        let token = auth
            .issue_scoped(&Scope::ALL, Duration::from_secs(60))
            .expect("token");
        token.expose().to_owned()
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::sync::atomic::{AtomicBool, Ordering};

    use serde_json::json;
    use tokio::sync::mpsc;
    use transitus_script::rpc::RpcClient;

    use super::test_support::{TestEndpoint, client_token, runtime, settings};
    use super::*;
    use crate::automation::GuiHost;
    use crate::session_lock::VaultSlot;

    fn api(dir: &Path) -> Arc<Api> {
        let (events, _rx) = mpsc::unbounded_channel();
        let host = Arc::new(GuiHost::new(events, VaultSlot::default()));
        Arc::new(Api::open(dir, LockedFields::default(), host).expect("api"))
    }

    async fn sessions(endpoint: &Endpoint, token: &str) -> Result<serde_json::Value, RpcError> {
        RpcClient::connect(endpoint, token)
            .await?
            .call("sessions.list", json!({}))
            .await
    }

    #[test]
    fn an_enabled_setting_starts_a_server_that_an_authenticated_client_reaches() {
        let rt = runtime();
        let _guard = rt.enter();
        let (dir, fixture) = (tempfile::tempdir().expect("dir"), TestEndpoint::new());
        let api = api(dir.path());
        let mut local = fixture.local_api();
        let (enabled, locked) = settings(true, false);

        let notice = local.sync(Some(&api), &enabled, &locked);

        assert_eq!(notice, None);
        assert!(local.is_running());
        let token = client_token(&local.authenticator().expect("authenticator"));
        let listed = rt.block_on(sessions(&fixture.endpoint, &token));
        assert_eq!(listed.expect("sessions"), json!([]));
        let refused = rt.block_on(sessions(&fixture.endpoint, "not-a-token"));
        assert!(refused.is_err(), "a wrong token is refused");
    }

    #[test]
    fn a_disabling_policy_keeps_the_server_down_and_the_keyring_unread() {
        let rt = runtime();
        let _guard = rt.enter();
        let (dir, fixture) = (tempfile::tempdir().expect("dir"), TestEndpoint::new());
        let api = api(dir.path());
        let read = Arc::new(AtomicBool::new(false));
        let endpoint = fixture.endpoint.clone();
        let flag = read.clone();
        let mut local = LocalApi::new(
            Box::new(move || {
                flag.store(true, Ordering::SeqCst);
                BearerToken::generate()
            }),
            Box::new(move || Ok(endpoint.clone())),
        );
        let (disabled, locked) = settings(false, true);

        let notice = local.sync(Some(&api), &disabled, &locked);

        assert_eq!(notice, None);
        assert!(!local.is_running());
        assert!(!read.load(Ordering::SeqCst));
        assert!(local.authenticator().is_none());
        let open = rt.block_on(RpcClient::open(&fixture.endpoint));
        assert!(matches!(open, Err(RpcError::NotRunning(_))));
    }

    #[test]
    fn switching_the_setting_stops_and_restarts_the_server_with_the_same_authenticator() {
        let rt = runtime();
        let _guard = rt.enter();
        let (dir, fixture) = (tempfile::tempdir().expect("dir"), TestEndpoint::new());
        let api = api(dir.path());
        let mut local = fixture.local_api();
        let (on, locked) = settings(true, false);
        let (off, _) = settings(false, false);

        let _ = local.sync(Some(&api), &on, &locked);
        let auth = local.authenticator().expect("authenticator");
        let _ = local.sync(Some(&api), &off, &locked);

        assert!(!local.is_running());
        let open = rt.block_on(RpcClient::open(&fixture.endpoint));
        assert!(matches!(open, Err(RpcError::NotRunning(_))));

        let _ = local.sync(Some(&api), &on, &locked);

        assert!(local.is_running());
        assert!(Arc::ptr_eq(
            &auth,
            &local.authenticator().expect("authenticator")
        ));
        let token = client_token(&local.authenticator().expect("authenticator"));
        rt.block_on(sessions(&fixture.endpoint, &token))
            .expect("sessions");
    }

    #[test]
    fn each_failure_to_start_is_a_notice_and_never_a_running_server() {
        let rt = runtime();
        let _guard = rt.enter();
        let (dir, fixture) = (tempfile::tempdir().expect("dir"), TestEndpoint::new());
        let api = api(dir.path());
        let (on, locked) = settings(true, false);

        let mut keyring_down = LocalApi::new(
            Box::new(|| Err(AuthError::Keyring("locked".into()))),
            Box::new(|| unreachable!("the endpoint is not needed without a token")),
        );
        let mut no_runtime_dir = LocalApi::new(
            Box::new(BearerToken::generate),
            Box::new(|| Err(RpcError::NoRuntimeDir)),
        );
        let mut first = fixture.local_api();
        let mut second = fixture.local_api();
        let _ = first.sync(Some(&api), &on, &locked);

        let keyring = keyring_down.sync(Some(&api), &on, &locked);
        let runtime_dir = no_runtime_dir.sync(Some(&api), &on, &locked);
        let taken = second.sync(Some(&api), &on, &locked);
        let no_api = fixture.local_api().sync(None, &on, &locked);

        assert!(keyring.expect("notice").contains("locked"));
        assert!(runtime_dir.expect("notice").contains("XDG_RUNTIME_DIR"));
        assert_eq!(taken.as_deref(), Some(strings::LOCAL_API_ALREADY_RUNNING));
        assert_eq!(no_api.as_deref(), Some(strings::LOCAL_API_NO_API));
        for local in [&keyring_down, &no_runtime_dir, &second] {
            assert!(!local.is_running());
        }
        assert!(first.is_running(), "the first instance keeps serving");
    }

    /// The owner token the keyring would hold.
    struct Keyring(String);

    impl transitus_script::rpc::TokenStore for Keyring {
        fn load(&self) -> Result<Option<transitus_core::logging::Secret<String>>, AuthError> {
            Ok(Some(transitus_core::logging::Secret::new(self.0.clone())))
        }

        fn save(&self, _token: &str) -> Result<(), AuthError> {
            unreachable!("the token is already stored")
        }
    }

    #[test]
    fn the_script_identity_switch_applies_to_the_running_server_without_a_restart() {
        let rt = runtime();
        let _guard = rt.enter();
        let (dir, fixture) = (tempfile::tempdir().expect("dir"), TestEndpoint::new());
        let api = api(dir.path());
        let owner = BearerToken::generate().expect("owner").expose().to_owned();
        let stored = owner.clone();
        let endpoint = fixture.endpoint.clone();
        let mut local = LocalApi::new(
            Box::new(move || {
                BearerToken::load(&Keyring(stored.clone())).map(|token| token.expect("valid"))
            }),
            Box::new(move || Ok(endpoint.clone())),
        );
        let (off, locked) = settings(true, false);
        let mut on = off.clone();
        on.local_api_script_identities = true;
        let claim = || {
            rt.block_on(async {
                RpcClient::connect(&fixture.endpoint, &owner)
                    .await?
                    .call(
                        "rpc.set_origin",
                        json!({ "label": "sync.lua", "attended": false,
                                "script": "network/netbox_sync.py" }),
                    )
                    .await
            })
        };

        let _ = local.sync(Some(&api), &off, &locked);
        let refused = claim();
        let _ = local.sync(Some(&api), &on, &locked);
        let allowed = claim();
        let _ = local.sync(Some(&api), &off, &locked);
        let refused_again = claim();

        assert!(
            matches!(&refused, Err(err) if err.to_string().contains("act as a script")),
            "{refused:?}"
        );
        allowed.expect("the switch lets the owner token act as a script");
        assert!(refused_again.is_err(), "turned off again without a restart");
        assert!(local.is_running());
    }
}
