//! A disposable local API server for the Python client tests (`sdk/python/tests`): a real
//! `RpcServer` over a fake GUI host, a throwaway store with one folder and two sessions, and a
//! temporary endpoint. It prints one JSON line (endpoint, tokens, ids) and serves until stdin
//! reaches end of file.
//!
//! The host answers every `ui.*` question as a user who accepts what is offered would, runs
//! `tabs.run_command` by echoing the command, and has two open terminal tabs (1 and 2). Besides
//! the owner and a read-only token the line holds scoped tokens for a run bound to tab 1, a run
//! that may act on any tab, an unattended run and a run that only asks questions.
//!
//! Its vault holds two script secrets (`script_secrets` in the line: `netbox` and `nautobot`,
//! each allowing only its inventory sync example), and the line has tokens for runs of those
//! examples, for a run of another script listing `netbox` and the missing `missing`, and for a
//! run against a second server (`locked_endpoint`) whose vault is locked, and for an inventory sync
//! run without the `credentials:assign` scope.

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Value, json};
use transitus_core::broadcast::SendTarget;
use transitus_core::logging::Secret;
use transitus_core::model::{
    ButtonBarId, CredentialRef, ScriptIdentity, ScriptSecretName, SessionId,
};
use transitus_core::settings::LockedFields;
use transitus_script::api::{
    Api, ApiError, BroadcastCaller, CallOrigin, CommandMode, CommandOutput, CompletedBy, ErrorKind,
    FormFieldType, Host, HostFuture, RunCommandSpec, ScreenText, SecretValue, SendResult, TabId,
    TabInfo, TabKind, TabState, UiAnswer, UiPrompt, VaultMatch, VaultMatchReason, WaitMatch,
    WaitPattern,
};
use transitus_script::rpc::{
    Authenticator, BearerToken, Endpoint, LocalApiState, RpcClient, RpcServer, Scope,
};
use uuid::Uuid;

/// What every `ui.secret` and `secret` form field of the fixture "types"; the Python tests know
/// its length and check that the text itself never comes back.
const TYPED_SECRET: &str = "fixture-secret";

/// The vault entry `vault.find` returns for the label `netops-ro`; the label `shared` is
/// ambiguous and every other label is missing.
const NETOPS_RO: CredentialRef = CredentialRef(Uuid::from_u128(0x6e65_746f_7073));

/// The script secrets of the fixture vault: name, value (the API tokens the inventory stub
/// server accepts: a NetBox v2 `nbt_` token and a classic Nautobot token) and the one script
/// each allows, the built-in inventory sync script that reads it.
const SCRIPT_SECRETS: [(&str, &str, &str); 2] = [
    (
        "netbox",
        "nbt_fixturekey01.0123456789abcdef0123456789abcdef01234567",
        "builtin:inventory/inventory_netbox.py",
    ),
    (
        "nautobot",
        "0123456789abcdef0123456789abcdef01234567",
        "builtin:inventory/inventory_nautobot.py",
    ),
];

/// A host with two open terminal tabs and no way to connect: it answers prompts with what they
/// offer and runs commands by echoing them. Its vault holds [`SCRIPT_SECRETS`], or is locked.
struct FakeGui {
    locked: bool,
    /// Script secret name to value and allowed scripts.
    secrets: Mutex<HashMap<String, (String, Vec<ScriptIdentity>)>>,
}

impl FakeGui {
    fn new(locked: bool) -> Self {
        let secrets = SCRIPT_SECRETS
            .iter()
            .map(|(name, value, script)| {
                let allowed = vec![ScriptIdentity::parse(script).expect("identity")];
                ((*name).to_owned(), ((*value).to_owned(), allowed))
            })
            .collect();
        Self {
            locked,
            secrets: Mutex::new(secrets),
        }
    }

    /// Fails as the real vault does: locked, no such secret, or a script it does not allow.
    fn check(&self, script: &ScriptIdentity, name: &ScriptSecretName) -> Result<(), ApiError> {
        if self.locked {
            return Err(ApiError::new(ErrorKind::Unavailable, "the vault is locked"));
        }
        match self.secrets.lock().expect("lock").get(name.as_str()) {
            None => Err(ApiError::not_found("no such script secret")),
            Some((_, allowed)) if !allowed.contains(script) => Err(ApiError::denied("not allowed")),
            Some(_) => Ok(()),
        }
    }

    fn tab(id: u64, title: &str) -> TabInfo {
        TabInfo {
            id: TabId(id),
            session: None,
            title: title.to_owned(),
            kind: TabKind::Terminal,
            state: TabState::Connected,
            local_shell: false,
        }
    }

    /// The answer of a user who accepts the first enabled choice, the checked options and the
    /// field defaults.
    fn answer(prompt: UiPrompt) -> UiAnswer {
        match prompt {
            UiPrompt::Confirm(_) => UiAnswer::Confirm(true),
            UiPrompt::Select(request) => request
                .options
                .into_iter()
                .find(|option| option.disabled != Some(true))
                .map_or(UiAnswer::Dismissed, |option| UiAnswer::Select(option.value)),
            UiPrompt::Choose(request) => request
                .buttons
                .into_iter()
                .next()
                .map_or(UiAnswer::Dismissed, |button| UiAnswer::Choose(button.value)),
            UiPrompt::Checklist(request) => UiAnswer::Checklist(
                request
                    .options
                    .into_iter()
                    .filter(|option| option.checked == Some(true) && option.disabled != Some(true))
                    .map(|option| option.value)
                    .collect(),
            ),
            UiPrompt::Input(request) => {
                UiAnswer::Input(request.default.unwrap_or_else(|| "typed".to_owned()))
            }
            UiPrompt::Form(request) => {
                let (secret_fields, plain): (Vec<_>, Vec<_>) = request
                    .fields
                    .into_iter()
                    .partition(|field| field.field_type == FormFieldType::Secret);
                UiAnswer::Form {
                    values: plain
                        .into_iter()
                        .filter_map(|field| field.default.map(|value| (field.name, value)))
                        .collect(),
                    secrets: secret_fields
                        .into_iter()
                        .map(|field| (field.name, Self::typed_secret()))
                        .collect(),
                }
            }
            UiPrompt::Secret(_) => UiAnswer::Secret(Self::typed_secret()),
        }
    }

    fn typed_secret() -> SecretValue {
        SecretValue::new(Secret::new(TYPED_SECRET.to_owned()))
    }
}

impl Host for FakeGui {
    fn tabs(&self) -> HostFuture<'_, Vec<TabInfo>> {
        Box::pin(async { Ok(vec![Self::tab(1, "core-sw1"), Self::tab(2, "core-sw2")]) })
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
        Box::pin(async move {
            Ok(labels
                .into_iter()
                .map(|label| match label.as_str() {
                    "netops-ro" => VaultMatch::found(label, NETOPS_RO),
                    "shared" => VaultMatch::unmatched(label, VaultMatchReason::Ambiguous),
                    _ => VaultMatch::unmatched(label, VaultMatchReason::Missing),
                })
                .collect())
        })
    }

    fn check_vault_entries(
        &self,
        _origin: CallOrigin,
        _ids: Vec<CredentialRef>,
    ) -> HostFuture<'_, ()> {
        let checked = if self.locked {
            Err(ApiError::new(ErrorKind::Unavailable, "the vault is locked"))
        } else {
            Ok(())
        };
        Box::pin(async move { checked })
    }

    fn resolve_password(
        &self,
        _origin: CallOrigin,
        _id: CredentialRef,
    ) -> HostFuture<'_, Secret<String>> {
        Box::pin(async { Err(ApiError::denied("never over RPC")) })
    }

    fn script_secret(
        &self,
        _origin: CallOrigin,
        script: ScriptIdentity,
        name: ScriptSecretName,
    ) -> HostFuture<'_, Secret<String>> {
        let read = self.check(&script, &name).map(|()| {
            let secrets = self.secrets.lock().expect("lock");
            Secret::new(secrets[name.as_str()].0.clone())
        });
        Box::pin(async move { read })
    }

    fn set_script_secret(
        &self,
        _origin: CallOrigin,
        script: ScriptIdentity,
        name: ScriptSecretName,
        value: Secret<String>,
    ) -> HostFuture<'_, bool> {
        let written = match self.check(&script, &name) {
            Ok(()) => {
                let mut secrets = self.secrets.lock().expect("lock");
                let stored = secrets.get_mut(name.as_str()).expect("checked");
                stored.0.clone_from(value.expose_secret());
                Ok(false)
            }
            Err(err) if err.kind == ErrorKind::NotFound => {
                let entry = (value.expose_secret().clone(), vec![script]);
                self.secrets
                    .lock()
                    .expect("lock")
                    .insert(name.as_str().to_owned(), entry);
                Ok(true)
            }
            Err(err) => Err(err),
        };
        Box::pin(async move { written })
    }

    fn ui(&self, _origin: CallOrigin, prompt: UiPrompt) -> HostFuture<'_, UiAnswer> {
        Box::pin(async move { Ok(Self::answer(prompt)) })
    }

    fn run_command(
        &self,
        _origin: CallOrigin,
        spec: RunCommandSpec,
    ) -> HostFuture<'_, CommandOutput> {
        Box::pin(async move {
            let mode = spec.fixed_mode().unwrap_or(CommandMode::Exec);
            spec.check_resolved(mode)?;
            let mut stdout = format!("ran: {}", spec.command());
            if let Some(typing) = spec.secret_input() {
                stdout.push_str(&format!(
                    " [typed {} bytes after {}]",
                    typing.value().expose_secret().len(),
                    typing.prompt()
                ));
            }
            let (exit_status, completed_by) = match mode {
                CommandMode::Exec => (Some(0), CompletedBy::Exit),
                CommandMode::Shell => (None, CompletedBy::Prompt),
            };
            Ok(CommandOutput {
                mode,
                stdout,
                stderr: String::new(),
                exit_status,
                signal: None,
                truncated: false,
                completed_by,
            })
        })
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

/// A token for the run `params` describe (`rpc.issue_token` without the lifetime), valid for an hour.
async fn issue_token(owner: &mut RpcClient, mut params: Value) -> String {
    params["ttl_secs"] = json!(3600);
    let issued = owner.call("rpc.issue_token", params).await.expect("token");
    issued["token"].as_str().expect("token text").to_owned()
}

/// A token holding `scopes` for a run of the script `script` whose manifest lists `secrets`
/// (`rpc.issue_token` with the script claims), valid for an hour.
async fn script_token(
    owner: &mut RpcClient,
    scopes: &[&str],
    script: &str,
    secrets: &[&str],
) -> String {
    let label = script.rsplit('/').next().unwrap_or(script);
    issue_token(
        owner,
        json!({ "scopes": scopes, "label": label, "script": script, "secrets": secrets }),
    )
    .await
}

/// One fixture server: its store and runtime folders, endpoint, owner token and handle.
struct Served {
    _data: tempfile::TempDir,
    _runtime: tempfile::TempDir,
    endpoint: Endpoint,
    owner: String,
    auth: Arc<Authenticator>,
    handle: transitus_script::rpc::RpcHandle,
}

impl Served {
    fn start(host: FakeGui) -> Self {
        let data = tempfile::tempdir().expect("data dir");
        let runtime = tempfile::tempdir().expect("runtime dir");
        let api = Arc::new(
            Api::open(data.path(), LockedFields::default(), Arc::new(host))
                .expect("open the store"),
        );
        let owner = BearerToken::generate().expect("owner token");
        let owner_text = owner.expose().to_owned();
        let auth = Arc::new(Authenticator::new(owner));
        // The fixture issues script-bound tokens over the owner connection, as a Transitus with
        // Forwarded script secrets turned on does.
        auth.allow_owner_script_claims(true);
        let endpoint = endpoint_in(runtime.path());
        let handle = RpcServer::new(api, auth.clone())
            .start(LocalApiState::Enabled, &endpoint)
            .expect("start the server");
        Self {
            _data: data,
            _runtime: runtime,
            endpoint,
            owner: owner_text,
            auth,
            handle,
        }
    }

    async fn owner(&self) -> RpcClient {
        RpcClient::connect(&self.endpoint, &self.owner)
            .await
            .expect("connect")
    }
}

/// The scopes of the inventory sync examples.
const SYNC_SCOPES: [&str; 5] = [
    "sessions:read",
    "sessions:write",
    "vault:list",
    "credentials:assign",
    "secrets:read",
];

#[tokio::main(flavor = "multi_thread")]
async fn main() {
    let served = Served::start(FakeGui::new(false));
    let locked = Served::start(FakeGui::new(true));
    let (endpoint, auth, owner_text) = (&served.endpoint, &served.auth, &served.owner);

    let mut owner_client = served.owner().await;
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

    let tab_scopes = ["tabs:read", "tabs:write", "tabs:exec", "ui:prompt"];
    let any_scopes = [
        "tabs:read",
        "tabs:write",
        "tabs:exec",
        "ui:prompt",
        "tabs:any",
    ];
    let bound = issue_token(
        &mut owner_client,
        json!({ "scopes": tab_scopes, "label": "bound.py", "tab": 1 }),
    )
    .await;
    let any_tab = issue_token(
        &mut owner_client,
        json!({ "scopes": any_scopes, "label": "any.py" }),
    )
    .await;
    let unattended = issue_token(
        &mut owner_client,
        json!({ "scopes": ["ui:prompt"], "label": "unattended.py", "attended": false }),
    )
    .await;
    let prompt = issue_token(
        &mut owner_client,
        json!({ "scopes": ["ui:prompt"], "label": "example_prompt.py" }),
    )
    .await;
    let netbox_sync = script_token(
        &mut owner_client,
        &SYNC_SCOPES,
        "builtin:inventory/inventory_netbox.py",
        &["netbox"],
    )
    .await;
    let nautobot_sync = script_token(
        &mut owner_client,
        &SYNC_SCOPES,
        "builtin:inventory/inventory_nautobot.py",
        &["nautobot"],
    )
    .await;
    let other_script = script_token(
        &mut owner_client,
        &["secrets:read", "secrets:write"],
        "tools/other.py",
        &["netbox", "missing"],
    )
    .await;
    let unassigned_scopes: Vec<&str> = SYNC_SCOPES
        .into_iter()
        .filter(|scope| *scope != "credentials:assign")
        .collect();
    let unassigned_netbox_sync = script_token(
        &mut owner_client,
        &unassigned_scopes,
        "builtin:inventory/inventory_netbox.py",
        &["netbox"],
    )
    .await;
    let mut locked_owner = locked.owner().await;
    let locked_netbox_sync = script_token(
        &mut locked_owner,
        &SYNC_SCOPES,
        "builtin:inventory/inventory_netbox.py",
        &["netbox"],
    )
    .await;
    let secrets: serde_json::Map<String, Value> = SCRIPT_SECRETS
        .iter()
        .map(|(name, value, _)| ((*name).to_owned(), json!(value)))
        .collect();

    println!(
        "{}",
        json!({
            "endpoint": endpoint.path().to_string_lossy(),
            "owner_token": owner_text,
            "read_only_token": read_only.expose(),
            "bound_token": bound,
            "any_tab_token": any_tab,
            "unattended_token": unattended,
            "prompt_token": prompt,
            "netbox_sync_token": netbox_sync,
            "nautobot_sync_token": nautobot_sync,
            "unassigned_netbox_sync_token": unassigned_netbox_sync,
            "other_script_token": other_script,
            "locked_endpoint": locked.endpoint.path().to_string_lossy(),
            "locked_netbox_sync_token": locked_netbox_sync,
            "script_secrets": secrets,
            "folder": folder["id"],
            "typed_secret_len": TYPED_SECRET.len(),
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
    drop((owner_client, locked_owner));
    served.handle.shutdown().await;
    locked.handle.shutdown().await;
}
