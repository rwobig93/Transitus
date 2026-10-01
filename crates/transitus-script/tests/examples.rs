//! The shipped example scripts (`examples/`) run through the real script host against one
//! throwaway store, so they cannot drift from the engines and the API.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde_json::{Value, json};
use tempfile::TempDir;
use transitus_core::broadcast::SendTarget;
use transitus_core::logging::Secret;
use transitus_core::model::{ButtonBarId, CredentialRef, SessionId};
use transitus_core::settings::LockedFields;
use transitus_script::api::{
    Api, ApiError, CancelToken, ErrorKind, Host, HostFuture, Request, ScreenText, TabId, TabInfo,
    WaitMatch, WaitPattern,
};
use transitus_script::host::{EngineRegistry, MemoryLog, RunRequest, ScriptHost};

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

    fn resolve_password(&self, _id: CredentialRef) -> HostFuture<'_, Secret<String>> {
        Box::pin(async { Err(ApiError::not_found("no vault")) })
    }
}

/// A store in a temp folder and the host that runs scripts against it.
struct Lab {
    _dir: TempDir,
    api: Arc<Api>,
    runtime: tokio::runtime::Runtime,
}

impl Lab {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let api = Api::open(dir.path(), LockedFields::default(), Arc::new(NoGui)).expect("api");
        Self {
            _dir: dir,
            api: Arc::new(api),
            runtime: tokio::runtime::Builder::new_current_thread()
                .build()
                .expect("runtime"),
        }
    }

    /// Runs an example with `key=value` arguments and returns what it printed.
    fn run(&self, example: &str, args: &[&str]) -> Vec<String> {
        let log = Arc::new(MemoryLog::default());
        let args: BTreeMap<String, String> = args
            .iter()
            .filter_map(|arg| arg.split_once('='))
            .map(|(key, value)| (key.to_owned(), value.to_owned()))
            .collect();
        let host = ScriptHost::new(self.api.clone(), EngineRegistry::builtin());
        host.run(RunRequest {
            path: example_path(example),
            args,
            cancel: CancelToken::new(),
            log: log.clone(),
        })
        .unwrap_or_else(|err| panic!("{example}: {err:?}"));
        log.lines().into_iter().map(|(_, line)| line).collect()
    }

    fn call(&self, method: &str, params: Value) -> Value {
        let request = Request::from_json(method, params).expect("request");
        self.runtime
            .block_on(self.api.call(request, &CancelToken::new()))
            .expect("call")
    }

    /// The sessions of the folder named `name`, by name.
    fn sessions_in(&self, name: &str) -> BTreeMap<String, Value> {
        let folders = self.call("folders.list", Value::Null);
        let folder = folders
            .as_array()
            .and_then(|all| all.iter().find(|folder| folder["name"] == name))
            .unwrap_or_else(|| panic!("no folder {name}: {folders}"));
        let sessions = self.call("sessions.list", json!({ "folder": folder["id"] }));
        sessions
            .as_array()
            .expect("array")
            .iter()
            .map(|session| {
                (
                    session["name"].as_str().expect("name").to_owned(),
                    session.clone(),
                )
            })
            .collect()
    }
}

fn example_path(example: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../examples")
        .join(example)
}

#[test]
fn the_lua_and_javascript_examples_work_on_one_store() {
    let lab = Lab::new();

    let created = lab.run("lua/bulk-create-from-csv.lua", &[]);
    let again = lab.run("lua/bulk-create-from-csv.lua", &[]);

    let imported = lab.sessions_in("Imported");
    assert_eq!(
        imported.keys().map(String::as_str).collect::<Vec<_>>(),
        ["core-sw1", "core-sw2", "edge-rtr1"]
    );
    assert_eq!(imported["edge-rtr1"]["protocol"]["port"], 2222);
    assert_eq!(
        created.last().map(String::as_str),
        Some("done: 3 created in folder Imported")
    );
    assert_eq!(
        again.last().map(String::as_str),
        Some("done: 0 created in folder Imported")
    );

    let dry_run = lab.run("js/update-jump-host.js", &["jump=core-sw1", "match=edge"]);
    assert_eq!(
        dry_run,
        [
            "would update edge-rtr1",
            "done: 1 to update (pass apply=true to save)"
        ]
    );
    assert!(lab.sessions_in("Imported")["edge-rtr1"]["protocol"]["proxy"].is_null());

    let applied = lab.run(
        "js/update-jump-host.js",
        &["jump=core-sw1", "match=edge", "apply=true"],
    );
    assert_eq!(applied, ["updated edge-rtr1", "done: 1 updated"]);
    let imported = lab.sessions_in("Imported");
    assert_eq!(
        imported["edge-rtr1"]["protocol"]["proxy"],
        json!({ "kind": "Session", "value": imported["core-sw1"]["id"] })
    );

    let repeated = lab.run(
        "js/update-jump-host.js",
        &["jump=core-sw1", "match=edge", "apply=true"],
    );
    assert_eq!(repeated, ["unchanged edge-rtr1", "done: 0 updated"]);
}
