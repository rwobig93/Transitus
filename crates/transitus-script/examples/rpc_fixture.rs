//! A disposable local API server for the Python client tests (`examples/python/tests`): a real
//! `RpcServer` over a fake GUI host, a throwaway store with one folder and two sessions, and a
//! temporary endpoint. It prints one JSON line (endpoint, tokens, ids) and serves until stdin
//! reaches end of file.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{Value, json};
use transitus_core::broadcast::SendTarget;
use transitus_core::logging::Secret;
use transitus_core::model::{ButtonBarId, CredentialRef, SessionId};
use transitus_core::settings::LockedFields;
use transitus_script::api::{
    Api, ApiError, ErrorKind, Host, HostFuture, ScreenText, TabId, TabInfo, WaitMatch, WaitPattern,
};
use transitus_script::rpc::{
    Authenticator, BearerToken, Endpoint, LocalApiState, RpcClient, RpcServer, Scope,
};

/// A host with no GUI: nothing is open and nothing can connect.
struct NoGui;

impl Host for NoGui {
    fn tabs(&self) -> HostFuture<'_, Vec<TabInfo>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn connect(&self, _session: SessionId) -> HostFuture<'_, TabInfo> {
        Box::pin(async { Err(ApiError::new(ErrorKind::Unavailable, "no GUI")) })
    }

    fn disconnect(&self, _tab: TabId) -> HostFuture<'_, ()> {
        Box::pin(async { Ok(()) })
    }

    fn send(&self, _tab: TabId, _bytes: Vec<u8>) -> HostFuture<'_, ()> {
        Box::pin(async { Ok(()) })
    }

    fn read_screen(&self, _tab: TabId) -> HostFuture<'_, ScreenText> {
        Box::pin(async { Err(ApiError::not_found("no tab")) })
    }

    fn read_scrollback(&self, _tab: TabId, _lines: u32) -> HostFuture<'_, Vec<String>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn wait_for(&self, _tab: TabId, _pattern: WaitPattern) -> HostFuture<'_, WaitMatch> {
        Box::pin(async { Err(ApiError::not_found("no tab")) })
    }

    fn broadcast(&self, _target: SendTarget<TabId>, _bytes: Vec<u8>) -> HostFuture<'_, Vec<TabId>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn invoke_button(&self, _tab: TabId, _bar: ButtonBarId, _index: u32) -> HostFuture<'_, ()> {
        Box::pin(async { Ok(()) })
    }

    fn vault_entries(&self) -> HostFuture<'_, Vec<CredentialRef>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn vault_usernames(
        &self,
        _ids: Vec<CredentialRef>,
    ) -> HostFuture<'_, std::collections::HashMap<CredentialRef, String>> {
        Box::pin(async { Ok(Default::default()) })
    }

    fn resolve_password(&self, _id: CredentialRef) -> HostFuture<'_, Secret<String>> {
        Box::pin(async { Err(ApiError::denied("never over RPC")) })
    }
}

#[cfg(windows)]
fn endpoint_in(runtime: &Path) -> Endpoint {
    let unique = runtime.file_name().expect("name").to_string_lossy();
    Endpoint::pipe(format!(r"\\.\pipe\transitus-fixture-{unique}"))
}

#[cfg(unix)]
fn endpoint_in(runtime: &Path) -> Endpoint {
    Endpoint::in_runtime_dir(Some(runtime.as_os_str())).expect("endpoint")
}

fn ssh_session(folder: &Value, name: &str) -> Value {
    json!({
        "name": name,
        "folder": folder,
        "protocol": {
            "protocol": "Ssh", "host": "10.0.0.1", "port": 22, "auth_method": "Password",
            "algorithm_profile": null, "credential": null, "proxy": null
        }
    })
}

#[tokio::main(flavor = "multi_thread")]
async fn main() {
    let data = tempfile::tempdir().expect("data dir");
    let runtime = tempfile::tempdir().expect("runtime dir");
    let api = Arc::new(
        Api::open(data.path(), LockedFields::default(), Arc::new(NoGui)).expect("open the store"),
    );
    let owner = BearerToken::generate().expect("owner token");
    let owner_text = owner.expose().to_owned();
    let auth = Arc::new(Authenticator::new(owner));
    let endpoint = endpoint_in(runtime.path());
    let handle = RpcServer::new(api, auth.clone())
        .start(LocalApiState::Enabled, &endpoint)
        .expect("start the server");

    let mut owner_client = RpcClient::connect(&endpoint, &owner_text)
        .await
        .expect("connect");
    let folder = owner_client
        .call("folders.create", json!({ "name": "Lab" }))
        .await
        .expect("folder");
    for name in ["core-sw1", "core-sw2"] {
        owner_client
            .call("sessions.create", ssh_session(&folder["id"], name))
            .await
            .expect("session");
    }
    let read_only = auth
        .issue_scoped(&[Scope::SessionsRead], Duration::from_secs(3600))
        .expect("scoped token");

    println!(
        "{}",
        json!({
            "endpoint": endpoint.path().to_string_lossy(),
            "owner_token": owner_text,
            "read_only_token": read_only.expose(),
            "folder": folder["id"],
        })
    );

    tokio::task::spawn_blocking(|| {
        let mut line = String::new();
        while std::io::stdin().read_line(&mut line).is_ok_and(|n| n > 0) {
            line.clear();
        }
    })
    .await
    .expect("stdin wait");
    handle.shutdown().await;
}
