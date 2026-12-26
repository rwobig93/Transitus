//! The shipped example scripts (`examples/`) run through the real script host against one
//! throwaway store, so they cannot drift from the engines and the API.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde_json::{Value, json};
use tempfile::TempDir;
use transitus_core::broadcast::SendTarget;
use transitus_core::button_bar::HookArg;
use transitus_core::logging::Secret;
use transitus_core::model::{ButtonBarId, CredentialRef, SessionId};
use transitus_core::settings::LockedFields;
use transitus_script::api::{
    Api, ApiError, BroadcastCaller, CallOrigin, CancelToken, CommandMode, CommandOutput,
    CompletedBy, ErrorKind, Host, HostFuture, Request, RunCommandSpec, ScreenText, ScriptError,
    SendResult, TabId, TabInfo, VaultMatch, VaultMatchReason, WaitMatch, WaitPattern,
};
use transitus_script::host::{
    EngineRegistry, Manifest, MemoryLog, Parameters, RunOrigin, RunRequest, ScriptHost,
};
use transitus_script::rpc::Scope;
use uuid::Uuid;

/// The vault entry that `netops-ro` names in [`NoGui`].
const NETOPS_RO: CredentialRef = CredentialRef(Uuid::from_u128(0x6e65_746f_7073));

/// A host with no GUI: nothing is open and nothing can connect. Its vault knows the labels
/// `netops-ro` (one entry) and `shared` (two entries), or, with `vault_known` false, was never
/// unlocked.
struct NoGui {
    vault_known: bool,
}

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

    fn send(&self, _tab: TabId, _bytes: Vec<u8>) -> HostFuture<'_, SendResult> {
        Box::pin(async { Ok(SendResult::default()) })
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

    fn broadcast(
        &self,
        _target: SendTarget<TabId>,
        _bytes: Vec<u8>,
        _caller: BroadcastCaller,
    ) -> HostFuture<'_, Vec<TabId>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn invoke_button(&self, _tab: TabId, _bar: ButtonBarId, _index: u32) -> HostFuture<'_, ()> {
        Box::pin(async { Ok(()) })
    }

    fn run_command(
        &self,
        _origin: CallOrigin,
        spec: RunCommandSpec,
    ) -> HostFuture<'_, CommandOutput> {
        let stdout = format!("ran on tab {}", spec.tab().0);
        Box::pin(async move {
            Ok(CommandOutput {
                mode: CommandMode::Exec,
                stdout,
                stderr: String::new(),
                exit_status: Some(0),
                signal: None,
                truncated: false,
                completed_by: CompletedBy::Exit,
            })
        })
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

    fn vault_find(&self, labels: Vec<String>) -> HostFuture<'_, Vec<VaultMatch>> {
        let known = self.vault_known;
        Box::pin(async move {
            Ok(labels
                .into_iter()
                .map(|label| match (known, label.as_str()) {
                    (false, _) => VaultMatch::unavailable(label),
                    (true, "netops-ro") => VaultMatch::found(label, NETOPS_RO),
                    (true, "shared") => VaultMatch::unmatched(label, VaultMatchReason::Ambiguous),
                    (true, _) => VaultMatch::unmatched(label, VaultMatchReason::Missing),
                })
                .collect())
        })
    }

    fn resolve_password(
        &self,
        _origin: CallOrigin,
        _id: CredentialRef,
    ) -> HostFuture<'_, Secret<String>> {
        Box::pin(async { Err(ApiError::not_found("no vault")) })
    }
}

/// A store in a temp folder and the host that runs scripts against it.
struct Lab {
    /// Kept for the store's lifetime; removed on drop.
    _dir: TempDir,
    api: Arc<Api>,
    runtime: tokio::runtime::Runtime,
}

impl Lab {
    fn new() -> Self {
        Self::with_vault(true)
    }

    /// A lab whose vault was never unlocked, so no label is known.
    fn without_unlocked_vault() -> Self {
        Self::with_vault(false)
    }

    fn with_vault(vault_known: bool) -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let api = Api::open(
            dir.path(),
            LockedFields::default(),
            Arc::new(NoGui { vault_known }),
        )
        .expect("api");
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
        self.run_as(example, args, RunOrigin::default())
    }

    /// [`Lab::run`] for a run that starts as `origin`.
    fn run_as(&self, example: &str, args: &[&str], origin: RunOrigin) -> Vec<String> {
        self.try_run_as(example, args, origin)
            .unwrap_or_else(|err| panic!("{example}: {err:?}"))
    }

    /// [`Lab::run_as`] that returns the failure of the run.
    fn try_run_as(
        &self,
        example: &str,
        args: &[&str],
        origin: RunOrigin,
    ) -> Result<Vec<String>, ScriptError> {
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
            origin,
        })?;
        Ok(log.lines().into_iter().map(|(_, line)| line).collect())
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
fn vault_find_answers_each_label_with_an_id_or_a_reason() {
    let found = Lab::new().call(
        "vault.find",
        json!({ "labels": [" netops-ro ", "shared", "nothing"] }),
    );
    let unavailable = Lab::without_unlocked_vault().call("vault.find", json!({ "labels": ["a"] }));

    assert_eq!(
        found,
        json!({ "matches": [
            { "label": "netops-ro", "id": NETOPS_RO.0.to_string() },
            { "label": "shared", "id": null, "reason": "ambiguous" },
            { "label": "nothing", "id": null, "reason": "missing" },
        ] })
    );
    assert_eq!(
        unavailable,
        json!({ "matches": [{ "label": "a", "id": null, "reason": "unavailable" }] })
    );
}

#[test]
fn the_keepalive_examples_create_a_profile_once() {
    let lab = Lab::new();

    let lua = lab.run(
        "lua/ensure-keepalive-profile.lua",
        &["name=Idle", "seconds=45"],
    );
    let lua_again = lab.run(
        "lua/ensure-keepalive-profile.lua",
        &["name=Idle", "seconds=45"],
    );
    let js = lab.run("js/ensure-keepalive-profile.js", &["name=Probe"]);
    let js_again = lab.run("js/ensure-keepalive-profile.js", &["name=Probe"]);

    assert_eq!(lua, ["created Idle"]);
    assert_eq!(lua_again, ["unchanged Idle"]);
    assert_eq!(js, ["created Probe"]);
    assert_eq!(js_again, ["unchanged Probe"]);
    let listed = lab.call("profiles.list", json!({ "kind": "keepalive" }));
    let profile = |name: &str| {
        let entry = listed
            .as_array()
            .and_then(|all| all.iter().find(|entry| entry["name"] == name))
            .unwrap_or_else(|| panic!("no profile {name}: {listed}"));
        lab.call(
            "profiles.get",
            json!({ "kind": "keepalive", "id": entry["id"] }),
        )
    };
    assert_eq!(
        profile("Idle")["protocol_keepalive"],
        json!({ "secs": 45, "nanos": 0 })
    );
    assert_eq!(
        profile("Probe")["protocol_keepalive"],
        json!({ "secs": 30, "nanos": 0 })
    );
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

#[test]
fn pick_and_confirm_takes_its_defaults_when_nobody_can_answer() {
    let lab = Lab::new();

    let lines = lab.run_as("js/pick-and-confirm.js", &[], RunOrigin::unattended());

    assert_eq!(lines, ["confirmed lab"]);
}

/// What an example declares: its path below `examples/`, its comment prefix, the API scopes of
/// its manifest and the names of its parameters.
struct Shipped {
    file: &'static str,
    comment: &'static str,
    scopes: &'static [&'static str],
    parameters: &'static [&'static str],
}

const SHIPPED: &[Shipped] = &[
    Shipped {
        file: "lua/bulk-create-from-csv.lua",
        comment: "--",
        scopes: &["sessions:read", "sessions:write"],
        parameters: &["csv", "folder"],
    },
    Shipped {
        file: "lua/ensure-keepalive-profile.lua",
        comment: "--",
        scopes: &["sessions:read", "profiles:write"],
        parameters: &["name", "seconds"],
    },
    Shipped {
        file: "lua/run-command-on-folder.lua",
        comment: "--",
        scopes: &[
            "sessions:read",
            "tabs:read",
            "tabs:write",
            "tabs:exec",
            "tabs:any",
        ],
        parameters: &["folder", "command", "prompt", "timeout"],
    },
    Shipped {
        file: "lua/run-command-on-tab.lua",
        comment: "--",
        scopes: &["tabs:exec"],
        parameters: &["tab", "command", "timeout"],
    },
    Shipped {
        file: "lua/ui-secret-sudo.lua",
        comment: "--",
        scopes: &["ui:prompt", "tabs:exec"],
        parameters: &["tab", "command", "timeout"],
    },
    Shipped {
        file: "js/ensure-keepalive-profile.js",
        comment: "//",
        scopes: &["sessions:read", "profiles:write"],
        parameters: &["name", "seconds"],
    },
    Shipped {
        file: "js/pick-and-confirm.js",
        comment: "//",
        scopes: &["ui:prompt"],
        parameters: &[],
    },
    Shipped {
        file: "js/update-jump-host.js",
        comment: "//",
        scopes: &["sessions:read", "sessions:write"],
        parameters: &["jump", "match", "apply"],
    },
    Shipped {
        file: "python/example_errors.py",
        comment: "#",
        scopes: &["sessions:read"],
        parameters: &[],
    },
    Shipped {
        file: "python/example_tab_command.py",
        comment: "#",
        scopes: &["tabs:exec"],
        parameters: &[],
    },
    Shipped {
        file: "python/example_prompt.py",
        comment: "#",
        scopes: &["ui:prompt"],
        parameters: &[],
    },
];

/// The parameters both built-in inventory sync scripts declare, as docs/user/inventory-sync-reference.md lists them.
const INVENTORY_SYNC_PARAMETERS: &[&str] = &[
    "url",
    "auth_file",
    "auth_name",
    "root",
    "sync_devices",
    "sync_vms",
    "device_folder",
    "vm_folder",
    "unknown_location_folder",
    "include_tags",
    "exclude_tags",
    "require_ip",
    "rack_info",
    "copy_tags",
    "use_vault_field",
    "vault_field",
    "vault_labels",
    "keep_existing_logins",
    "insecure_http",
    "protocol_rules",
    "max_delete_percent",
    "apply",
];

/// The built-in inventory sync scripts, below `builtin-scripts/`.
const INVENTORY_SCRIPTS: [&str; 2] = [
    "inventory/inventory_netbox.py",
    "inventory/inventory_nautobot.py",
];

fn builtin_script_path(script: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../builtin-scripts")
        .join(script)
}

#[test]
fn the_inventory_scripts_open_with_the_manifest_and_the_parameters_the_reference_lists() {
    for file in INVENTORY_SCRIPTS {
        let source = std::fs::read_to_string(builtin_script_path(file)).expect("read");
        let manifest = Manifest::parse_if_present(&source, "#")
            .unwrap_or_else(|err| panic!("{file}: {}", err.message))
            .unwrap_or_else(|| panic!("{file} has no manifest"));
        let parameters =
            Parameters::parse(&source, "#").unwrap_or_else(|err| panic!("{file}: {}", err.message));

        let scopes: Vec<_> = manifest.api.iter().map(|scope| scope.as_str()).collect();
        assert_eq!(
            scopes,
            [
                "sessions:read",
                "sessions:write",
                "vault:list",
                "credentials:assign",
                "secrets:read"
            ],
            "{file}"
        );
        assert_eq!(
            parameters.names().collect::<Vec<_>>(),
            INVENTORY_SYNC_PARAMETERS,
            "{file}"
        );
    }
}

#[test]
fn every_example_opens_with_the_manifest_and_the_parameters_it_documents() {
    for shipped in SHIPPED {
        let source = std::fs::read_to_string(example_path(shipped.file)).expect("read");

        let manifest = Manifest::parse_if_present(&source, shipped.comment)
            .unwrap_or_else(|err| panic!("{}: {}", shipped.file, err.message))
            .unwrap_or_else(|| panic!("{} has no manifest", shipped.file));
        let parameters = Parameters::parse(&source, shipped.comment)
            .unwrap_or_else(|err| panic!("{}: {}", shipped.file, err.message));

        let scopes: Vec<_> = manifest.api.iter().map(|scope| scope.as_str()).collect();
        assert_eq!(scopes, shipped.scopes, "{}", shipped.file);
        assert_eq!(
            parameters.names().collect::<Vec<_>>(),
            shipped.parameters,
            "{}",
            shipped.file
        );
    }
}

/// The texts between backticks in `text`, in order.
fn code_spans(text: &str) -> Vec<&str> {
    text.split('`').skip(1).step_by(2).collect()
}

#[test]
fn the_docs_list_every_scope() {
    let docs = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs");
    let read = |page: &str| std::fs::read_to_string(docs.join(page)).expect("page");
    let all: Vec<&str> = Scope::ALL.iter().map(|scope| scope.as_str()).collect();

    let capabilities = read("user/scripting-capabilities.md");
    let row = capabilities
        .lines()
        .find_map(|line| line.strip_prefix("| `api` |"))
        .and_then(|row| row.split('|').next())
        .expect("the row of the `api` key");
    assert_eq!(code_spans(row), all, "scripting-capabilities.md");

    let policy = read("admin/local-api-policy.md");
    let sentence = policy
        .split_once("The scopes are ")
        .and_then(|(_, rest)| rest.split(". ").next())
        .expect("the sentence that lists the scopes");
    assert_eq!(code_spans(sentence), all, "local-api-policy.md");

    let examples = read("user/script-examples.md");
    let table = examples
        .split_once("| Scope | Allows |")
        .and_then(|(_, rest)| rest.split("\n\n").next())
        .expect("the table of scopes");
    let rows: Vec<&str> = table
        .lines()
        .filter_map(|line| line.strip_prefix("| `")?.split('`').next())
        .collect();
    assert_eq!(rows, all, "script-examples.md");
}

#[test]
fn every_example_file_is_listed_above() {
    let mut on_disk: Vec<String> = ["lua", "js", "python"]
        .iter()
        .flat_map(|folder| {
            std::fs::read_dir(example_path(folder))
                .expect("read the examples folder")
                .map(move |entry| (folder, entry.expect("entry").file_name()))
        })
        .map(|(folder, name)| format!("{folder}/{}", name.to_string_lossy()))
        .filter(|path| [".lua", ".js", ".py"].iter().any(|ext| path.ends_with(ext)))
        .collect();
    on_disk.sort();

    let mut listed: Vec<&str> = SHIPPED.iter().map(|shipped| shipped.file).collect();
    listed.push("python/example_list_sessions.py");
    listed.sort_unstable();

    assert_eq!(on_disk, listed);
}

#[test]
fn only_the_folder_runner_acts_on_tabs_it_does_not_run_from() {
    for shipped in SHIPPED {
        assert_eq!(
            shipped.scopes.contains(&"tabs:any"),
            shipped.file == "lua/run-command-on-folder.lua",
            "{}",
            shipped.file
        );
    }
}

#[test]
fn update_jump_host_declares_what_the_command_line_checks() {
    let source = std::fs::read_to_string(example_path("js/update-jump-host.js")).expect("read");
    let parameters = Parameters::parse(&source, "//").expect("parameters");
    let given = |pairs: &[(&str, &str)]| -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect()
    };

    let without_jump = parameters
        .resolve(&given(&[("match", "edge")]), None)
        .expect("resolve");
    let complete = parameters
        .resolve(&given(&[("jump", "core-sw1"), ("match", "edge")]), None)
        .expect("resolve");
    let wrong_flag = parameters.resolve(
        &given(&[("jump", "core-sw1"), ("match", "edge"), ("apply", "yes")]),
        None,
    );

    assert_eq!(without_jump.missing, ["jump"]);
    assert!(complete.missing.is_empty());
    assert_eq!(complete.args["apply"], "false", "the default is filled in");
    assert!(wrong_flag.is_err(), "apply is a boolean");
}

#[test]
fn the_tab_examples_default_to_the_tab_the_run_is_bound_to() {
    let lab = Lab::new();
    let bound = || RunOrigin::default().with_tab(Some(TabId(7)));
    let example = "lua/run-command-on-tab.lua";

    let from_binding = lab.run_as(example, &[], bound());
    let named = lab.run_as(example, &["tab=7"], bound());
    let unbound = lab.try_run_as(example, &[], RunOrigin::default());
    let elsewhere = lab.try_run_as(example, &["tab=8"], bound());

    assert!(
        from_binding.contains(&"ran on tab 7".to_owned()),
        "{from_binding:?}"
    );
    assert_eq!(named, from_binding);
    let unbound = unbound.expect_err("no tab to act on");
    assert!(
        unbound.message.contains("not bound to a tab"),
        "{unbound:?}"
    );
    let elsewhere = elsewhere.expect_err("another tab");
    assert_eq!(elsewhere.kind, ErrorKind::TabOutOfScope, "{elsewhere:?}");
}

#[test]
fn the_tab_parameter_of_the_examples_is_optional() {
    for file in ["lua/run-command-on-tab.lua", "lua/ui-secret-sudo.lua"] {
        let source = std::fs::read_to_string(example_path(file)).expect("read");
        let parameters = Parameters::parse(&source, "--").expect("parameters");

        let resolved = parameters
            .resolve(&BTreeMap::new(), None)
            .unwrap_or_else(|err| panic!("{file}: {err:?}"));

        assert!(
            resolved.missing.is_empty(),
            "{file}: {:?}",
            resolved.missing
        );
        assert!(source.contains("transitus.run.info().tab"), "{file}");
    }
}

/// The usage guide of the built-in inventory sync scripts (`docs/user/inventory-sync.md`), read as the
/// fenced commands and argument lists a reader copies.
struct SyncGuide {
    text: String,
}

impl SyncGuide {
    fn read() -> Self {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/user/inventory-sync.md");
        Self {
            text: std::fs::read_to_string(path).expect("read the inventory sync guide"),
        }
    }

    /// The lines inside fenced code blocks as (language tag, line), with a line that ends in `\` or
    /// a backtick joined to the one after it.
    fn fenced_lines(&self) -> Vec<(String, String)> {
        let mut lines = Vec::new();
        let mut language: Option<String> = None;
        let mut pending = String::new();
        for line in self.text.lines() {
            if let Some(info) = line.trim_start().strip_prefix("```") {
                language = match language {
                    Some(_) => None,
                    None => Some(info.trim().to_owned()),
                };
                pending.clear();
                continue;
            }
            let Some(language) = &language else { continue };
            match line.strip_suffix('\\') {
                Some(head) => {
                    pending.push_str(head);
                    pending.push(' ');
                }
                None => {
                    pending.push_str(line);
                    lines.push((language.clone(), std::mem::take(&mut pending)));
                }
            }
        }
        lines
    }

    /// Every `--arg NAME=VALUE` in the fenced code, as (name, value).
    fn arguments(&self) -> Vec<(String, String)> {
        let mut found = Vec::new();
        for (_, line) in self.fenced_lines() {
            let mut words = line.split_whitespace();
            while let Some(word) = words.next() {
                if word != "--arg" {
                    continue;
                }
                let pair = words.next().expect("--arg is followed by NAME=VALUE");
                let (name, value) = pair.split_once('=').expect("--arg takes NAME=VALUE");
                found.push((name.to_owned(), value.trim_matches(['"', '`']).to_owned()));
            }
        }
        found
    }

    /// The `NAME=VALUE` lines of fenced `text` blocks: the arguments of a button, as (name, value).
    fn button_arguments(&self) -> Vec<(String, String)> {
        self.fenced_lines()
            .into_iter()
            .filter(|(language, _)| language == "text")
            .filter_map(|(_, line)| {
                let (name, value) = line.split_once('=')?;
                let is_name =
                    !name.is_empty() && name.chars().all(|c| c.is_ascii_lowercase() || c == '_');
                is_name.then(|| (name.to_owned(), value.to_owned()))
            })
            .collect()
    }

    /// Every `--option` of the `transitus-cli run-script` commands in the fenced code.
    fn options(&self) -> Vec<String> {
        self.fenced_lines()
            .into_iter()
            .filter(|(_, line)| line.contains("run-script"))
            .flat_map(|(_, line)| {
                line.split_whitespace()
                    .filter_map(|word| word.strip_prefix("--"))
                    .map(|name| {
                        name.chars()
                            .take_while(|c| c.is_ascii_lowercase() || *c == '-')
                            .collect::<String>()
                    })
                    .collect::<Vec<_>>()
            })
            .collect()
    }

    /// Whether any fenced line contains `text`.
    fn fenced_contains(&self, text: &str) -> bool {
        self.fenced_lines()
            .iter()
            .any(|(_, line)| line.contains(text))
    }
}

/// The long options of `transitus-cli run-script`, read from its argument struct.
fn run_script_options() -> Vec<String> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../transitus-cli/src/args.rs");
    let source = std::fs::read_to_string(path).expect("read args.rs");
    let body = source
        .split("pub struct RunScriptArgs {")
        .nth(1)
        .and_then(|rest| rest.split("\n}").next())
        .expect("the RunScriptArgs struct");
    body.lines()
        .filter_map(|line| line.trim().strip_prefix("pub "))
        .filter_map(|field| field.split(':').next())
        .filter(|field| *field != "script")
        .map(|field| match field {
            "args" => "arg".to_owned(),
            other => other.replace('_', "-"),
        })
        .collect()
}

#[test]
fn the_inventory_sync_guide_uses_only_names_the_scripts_and_the_command_line_declare() {
    let guide = SyncGuide::read();
    let options = run_script_options();
    let given: Vec<_> = guide
        .arguments()
        .into_iter()
        .chain(guide.button_arguments())
        .collect();
    let mut secrets = Vec::new();

    for file in INVENTORY_SCRIPTS {
        let source = std::fs::read_to_string(builtin_script_path(file)).expect("read");
        let parameters = Parameters::parse(&source, "#").expect("parameters");
        let declared: Vec<_> = parameters.names().collect();
        let manifest = Manifest::parse_if_present(&source, "#")
            .expect("manifest")
            .expect("the script has a manifest");
        for (name, _) in &given {
            assert!(
                declared.contains(&name.as_str()),
                "the guide passes `{name}`, which {file} does not declare"
            );
        }
        for secret in &manifest.secrets {
            assert!(
                guide.text.contains(&format!("`{}`", secret.as_str())),
                "the guide never names the script secret `{secret}` of {file}"
            );
            secrets.push(secret.as_str().to_owned());
        }
        assert!(guide.text.contains(&format!("builtin:{file}")), "{file}");
        assert!(guide.text.contains(&format!("builtin:{file}")), "{file}");
    }

    for (name, value) in &given {
        assert!(
            !HookArg::looks_like_credential(name),
            "`{name}` looks like a credential"
        );
        if name == "auth_name" {
            assert!(
                secrets.contains(value),
                "`auth_name={value}` is in no manifest secrets line"
            );
        }
    }
    for option in guide.options() {
        assert!(
            options.contains(&option),
            "`--{option}` is not an option of run-script"
        );
    }
    for needed in ["url", "auth_name", "auth_file", "apply"] {
        assert!(
            given.iter().any(|(name, _)| name == needed),
            "the guide has no example that passes `{needed}`"
        );
    }
    assert!(!guide.text.contains("NETBOX_TOKEN"));
    assert!(!guide.text.contains("NAUTOBOT_TOKEN"));
    assert!(
        !guide.fenced_contains("Environment="),
        "a unit file must not carry the token"
    );
}

/// The tags each fixture device carries, by the device's position (1-based) in the fixture.
fn fixture_device_tags(product: &str) -> BTreeMap<usize, Vec<String>> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/inventory")
        .join(product)
        .join("devices.json");
    let devices: Value =
        serde_json::from_str(&std::fs::read_to_string(path).expect("read devices")).expect("json");
    devices["results"]
        .as_array()
        .expect("results")
        .iter()
        .enumerate()
        .map(|(index, device)| {
            let mut names: Vec<String> = device["tags"]
                .as_array()
                .expect("tags")
                .iter()
                .map(|tag| tag["name"].as_str().expect("tag name").to_lowercase())
                .collect();
            names.sort();
            (index + 1, names)
        })
        .collect()
}

/// `DEVICE_TAGS` of the Python sync tests, which assert the sessions' tags against it.
fn expected_device_tags() -> BTreeMap<usize, Vec<String>> {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../sdk/python/tests/test_inventory_sync.py");
    let source = std::fs::read_to_string(path).expect("read the sync tests");
    let table = source
        .lines()
        .find_map(|line| line.strip_prefix("DEVICE_TAGS = {"))
        .and_then(|rest| rest.strip_suffix('}'))
        .expect("the DEVICE_TAGS table");
    table
        .split("), ")
        .map(|entry| {
            let (number, names) = entry.split_once(": (").expect("number: (names");
            let mut names: Vec<String> = names
                .trim_end_matches(')')
                .split(',')
                .map(|name| name.trim().trim_matches('"').to_owned())
                .filter(|name| !name.is_empty())
                .collect();
            names.sort();
            (number.trim().parse().expect("device number"), names)
        })
        .collect()
}

#[test]
fn the_inventory_fixtures_carry_the_tags_the_sync_tests_expect_on_the_sessions() {
    let expected = expected_device_tags();
    assert!(!expected.is_empty());
    for product in ["netbox", "nautobot"] {
        let fixture = fixture_device_tags(product);
        for (number, names) in &expected {
            assert_eq!(
                fixture.get(number),
                Some(names),
                "{product} device {number}"
            );
        }
        assert!(
            expected.values().any(|names| names.len() > 1),
            "a device with several tags is covered"
        );
    }
}

/// The text rules of a script manifest: a label or description is one line in sentence case, a
/// single sentence has no final period, and a text of several sentences ends each with one.
struct ManifestText;

impl ManifestText {
    fn problems(text: &str) -> Vec<String> {
        let mut found = Vec::new();
        if text.trim().is_empty() {
            return vec!["is empty".to_owned()];
        }
        if text != text.trim() || text.contains(['\n', '\r']) {
            found.push("is not one trimmed line".to_owned());
        }
        let sentences: Vec<&str> = text.split(". ").collect();
        for sentence in &sentences {
            if !sentence
                .chars()
                .next()
                .is_some_and(|first| first.is_uppercase() || first.is_ascii_digit())
            {
                found.push(format!("has the sentence `{sentence}` without a capital"));
            }
        }
        match (sentences.len() > 1, text.ends_with('.')) {
            (false, true) => found.push("is one sentence and has a final period".to_owned()),
            (true, false) => found.push("has several sentences and no final period".to_owned()),
            _ => {}
        }
        found
    }

    /// The problems of every label, description and script description of `source`, named after
    /// `file` and the parameter.
    fn check(file: &str, source: &str, comment: &str) -> Vec<String> {
        let parameters = Parameters::parse(source, comment)
            .unwrap_or_else(|err| panic!("{file}: {}", err.message));
        let mut found = Vec::new();
        let mut report = |what: String, text: Option<&str>, sentences_allowed: bool| match text {
            None => found.push(format!("{file}: {what} is missing")),
            Some(text) => {
                for problem in Self::problems(text) {
                    found.push(format!("{file}: {what} {problem}"));
                }
                if !sentences_allowed && text.ends_with('.') {
                    found.push(format!("{file}: {what} ends with a period"));
                }
            }
        };
        report(
            "the script description".to_owned(),
            parameters.description(),
            true,
        );
        for name in parameters.names() {
            let field = parameters.field(name).expect("a declared parameter");
            report(
                format!("the label of parameter `{name}`"),
                field.label.as_deref(),
                false,
            );
            report(
                format!("the description of parameter `{name}`"),
                field.description.as_deref(),
                true,
            );
        }
        found
    }
}

/// Every example script on disk with the comment prefix of its language.
fn example_files() -> Vec<(String, &'static str)> {
    let mut files = Vec::new();
    for (folder, extension, comment) in [
        ("lua", ".lua", "--"),
        ("js", ".js", "//"),
        ("python", ".py", "#"),
    ] {
        for entry in std::fs::read_dir(example_path(folder)).expect("read the examples folder") {
            let name = entry
                .expect("entry")
                .file_name()
                .to_string_lossy()
                .into_owned();
            if name.ends_with(extension) {
                files.push((format!("{folder}/{name}"), comment));
            }
        }
    }
    files.sort();
    files
}

#[test]
fn every_example_and_inventory_manifest_describes_the_script_and_each_parameter() {
    let mut problems = Vec::new();
    for (file, comment) in example_files() {
        let source = std::fs::read_to_string(example_path(&file)).expect("read");
        problems.extend(ManifestText::check(&file, &source, comment));
    }
    for file in INVENTORY_SCRIPTS {
        let source = std::fs::read_to_string(builtin_script_path(file)).expect("read");
        problems.extend(ManifestText::check(file, &source, "#"));
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

#[test]
fn the_manifest_text_rules_report_what_they_enforce() {
    let source = |body: &str| format!("# transitus:parameters\n{body}");
    let broken = source(
        "# description = \"lower case.\"\n# [[parameter]]\n# name = \"a\"\n# type = \"string\"\n",
    );
    let found = ManifestText::check("x.py", &broken, "#").join("\n");

    assert!(
        found.contains("x.py: the script description has the sentence"),
        "{found}"
    );
    assert!(
        found.contains("x.py: the label of parameter `a` is missing"),
        "{found}"
    );
    assert!(
        found.contains("x.py: the description of parameter `a` is missing"),
        "{found}"
    );
    assert!(
        ManifestText::check("x.py", "", "#")
            .join("\n")
            .contains("the script description is missing")
    );
    assert!(
        ManifestText::problems("One sentence.")
            .join("")
            .contains("final period")
    );
    assert!(
        ManifestText::problems("One. Two")
            .join("")
            .contains("no final period")
    );
    assert!(ManifestText::problems("One. Two.").is_empty());
    assert!(ManifestText::problems("One sentence").is_empty());
}
