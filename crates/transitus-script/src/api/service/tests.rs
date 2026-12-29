use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use serde_json::json;
use transitus_core::broadcast::SendTarget;
use transitus_core::model::{self as domain, ButtonBarId, FolderId, SessionId};
use transitus_core::profiles::protocol::chain::SessionSnapshotCache;
use transitus_core::storage::TypedStore;

use super::*;
use crate::api::export::{ExportCount, ExportJob, ExportWritten};
use crate::api::import::{ImportCount, ImportJob, ImportReport};
use crate::api::model::{
    CommandOutput, Event, ScreenText, SendResult, Session, TabId, TabInfo, VaultMatch,
    VaultMatchReason,
};
use crate::api::prompt::UiAnswer;
use crate::api::request::{ButtonAnswers, RunCommandSpec, WaitPattern};
use crate::api::text::{ReadTextSpec, TextPage};
use crate::api::validators::ProfileValidators;
use crate::api::{BroadcastCaller, LocalShellAccess, TabHolder, VaultAccess};

mod credentials;
mod dispatch_groups;
mod export;
mod forwards;
mod import;
mod local_shell;
mod locks;
mod profiles;
mod protocol_profiles;
mod read_block;
mod read_text;
mod run_command;
mod run_report;
mod script_secrets;
mod secrets;
mod tab_binding;
mod tab_hold;
mod ui;
mod vault_find;
mod vault_tags;

/// Holds the first call that arrives back until another one does, or until the other had many
/// turns to and is waiting elsewhere.
#[derive(Default)]
struct Meeting(AtomicUsize);

impl Meeting {
    async fn arrive(&self) {
        self.0.fetch_add(1, Ordering::SeqCst);
        for _ in 0..32 {
            if self.0.load(Ordering::SeqCst) > 1 {
                return;
            }
            tokio::task::yield_now().await;
        }
    }
}

/// A host that records what it was asked to do; `wait_for` never matches.
#[derive(Default)]
struct FakeHost {
    sent: Mutex<Vec<(TabId, Vec<u8>)>>,
    broadcasts: Mutex<Vec<(SendTarget<TabId>, Vec<u8>)>>,
    vault: Vec<CredentialRef>,
    usernames: HashMap<CredentialRef, String>,
    name_lookups: Mutex<Vec<CredentialRef>>,
    /// The vault entries `vault_find` knows by label; any other label is missing.
    labels: HashMap<String, CredentialRef>,
    /// Answers every `vault_find` label as unavailable, like a vault never unlocked.
    no_vault: bool,
    label_lookups: Mutex<Vec<Vec<String>>>,
    secret_reads: AtomicUsize,
    secret_origins: Mutex<Vec<CallOrigin>>,
    validators: ProfileValidators,
    /// What `ui` answers; it never answers when absent.
    ui_answer: Option<UiAnswer>,
    prompts: Mutex<Vec<(CallOrigin, UiPrompt)>>,
    /// Fired by `ui` once the prompt is recorded.
    cancel_on_ask: Option<CancelToken>,
    /// `ui` futures dropped before they answered.
    withdrawn: Arc<AtomicUsize>,
    /// What `run_command` returns; it never finishes when absent.
    command_output: Option<CommandOutput>,
    commands: Mutex<Vec<(CallOrigin, RunCommandSpec)>>,
    /// The text reads that reached the host.
    text_reads: Mutex<Vec<(TabId, ReadTextSpec)>>,
    /// The open tabs `tabs` lists; reading the screen of any other tab is `NotFound`.
    open: Vec<TabId>,
    /// The line `read_screen` shows; a prompt when empty.
    screen_line: String,
    /// The tabs of `open` that are local shells.
    local: Vec<TabId>,
    /// What `send` reports it had no key for.
    skipped: u32,
    /// The saved session behind a tab of `open`; the others are quick connects.
    sessions: Mutex<HashMap<TabId, SessionId>>,
    /// The progress and results that reached the host, by run.
    run_updates: Mutex<Vec<(RunKey, RunUpdate)>>,
    /// The vault access each button invocation was handed.
    button_vaults: Mutex<Vec<VaultAccess>>,
    /// The run holding each tab.
    holders: Mutex<HashMap<TabId, TabHolder>>,
    /// The tabs each run asked to hold, in order.
    acquired: Mutex<Vec<(RunKey, TabId)>>,
    /// Who each broadcast that reached the host came from.
    broadcast_callers: Mutex<Vec<BroadcastCaller>>,
    /// The script secrets and their allowed scripts.
    script_vault: script_secrets::FakeVault,
    /// The exports that reached the host.
    exports: Mutex<Vec<(CallOrigin, ExportJob)>>,
    /// The imports that reached the host.
    imports: Mutex<Vec<(CallOrigin, ImportJob)>>,
    /// The live forward calls that reached the host, by name and tab.
    forward_calls: Mutex<Vec<(&'static str, TabId)>>,
    /// Why `add_forward` fails; it succeeds when absent.
    forward_refusal: Option<(ErrorKind, String)>,
    /// What `vault_tag_credentials` answers; unknown when absent.
    tagged: Option<transitus_core::profiles::protocol::TagCredentials>,
    /// How often `vault_tag_credentials` was asked.
    tag_reads: AtomicUsize,
    /// The tags of each entry of `vault`, as `set_vault_tags` left them.
    vault_tags: Mutex<HashMap<CredentialRef, Vec<String>>>,
    /// Every `set_vault_tags` call that reached the host.
    tag_writes: Mutex<Vec<(CallOrigin, CredentialRef, Vec<String>)>>,
    /// Fails `set_vault_tags` and `check_vault_entries` as a locked vault does.
    vault_locked: bool,
    /// The scripts an entry of `vault` allows; any script when it is not here.
    entry_scripts: HashMap<CredentialRef, Vec<ScriptIdentity>>,
    /// The entries of each `check_vault_entries` call.
    entry_checks: Mutex<Vec<Vec<CredentialRef>>>,
    /// Where the callers of `vault_tag_credentials` wait for each other.
    meeting: Option<Meeting>,
}

impl Host for FakeHost {
    fn profile_validators(&self) -> ProfileValidators {
        self.validators.clone()
    }

    fn tabs(&self) -> HostFuture<'_, Vec<TabInfo>> {
        let tabs = self
            .open
            .iter()
            .map(|tab| TabInfo {
                id: *tab,
                session: self.sessions.lock().expect("lock").get(tab).copied(),
                title: format!("tab {}", tab.0),
                kind: crate::api::TabKind::Terminal,
                state: crate::api::TabState::Connected,
                local_shell: self.local.contains(tab),
            })
            .collect();
        Box::pin(async move { Ok(tabs) })
    }

    fn connect(&self, _session: SessionId) -> HostFuture<'_, TabInfo> {
        Box::pin(async { Err(ApiError::new(ErrorKind::Unavailable, "no GUI")) })
    }

    fn disconnect(&self, _tab: TabId) -> HostFuture<'_, ()> {
        Box::pin(async { Ok(()) })
    }

    fn forwards(&self, tab: TabId) -> HostFuture<'_, Vec<crate::api::ForwardInfo>> {
        self.forward_calls
            .lock()
            .expect("lock")
            .push(("forwards", tab));
        Box::pin(async { Ok(vec![forwards::info(1, 8080)]) })
    }

    fn add_forward(
        &self,
        tab: TabId,
        _spec: domain::PortForwardSpec,
    ) -> HostFuture<'_, crate::api::ForwardInfo> {
        self.forward_calls
            .lock()
            .expect("lock")
            .push(("add_forward", tab));
        let refusal = self.forward_refusal.clone();
        Box::pin(async move {
            match refusal {
                Some((kind, message)) => Err(ApiError::new(kind, message)),
                None => Ok(forwards::info(2, 9090)),
            }
        })
    }

    fn remove_forward(&self, tab: TabId, _id: u64) -> HostFuture<'_, ()> {
        self.forward_calls
            .lock()
            .expect("lock")
            .push(("remove_forward", tab));
        Box::pin(async { Ok(()) })
    }

    fn send(&self, tab: TabId, bytes: Vec<u8>) -> HostFuture<'_, SendResult> {
        self.sent.lock().expect("lock").push((tab, bytes));
        let skipped = self.skipped;
        Box::pin(async move { Ok(SendResult { skipped }) })
    }

    fn read_screen(&self, tab: TabId) -> HostFuture<'_, ScreenText> {
        let open = self.open.contains(&tab);
        let line = if self.screen_line.is_empty() {
            "$ ".to_owned()
        } else {
            self.screen_line.clone()
        };
        Box::pin(async move {
            if open {
                Ok(ScreenText {
                    lines: vec![line],
                    cursor_row: 0,
                    cursor_column: 2,
                })
            } else {
                Err(ApiError::not_found("no tab"))
            }
        })
    }

    fn read_scrollback(&self, _tab: TabId, _lines: u32) -> HostFuture<'_, Vec<String>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn read_text(&self, tab: TabId, spec: ReadTextSpec) -> HostFuture<'_, TextPage> {
        self.text_reads.lock().expect("lock").push((tab, spec));
        Box::pin(async {
            Ok(TextPage {
                lines: vec!["line".into()],
                first_line: 7,
                next_line: 8,
                oldest_line: 5,
                lost_lines: 0,
                truncated: false,
            })
        })
    }

    fn wait_for(&self, _tab: TabId, _pattern: WaitPattern) -> HostFuture<'_, WaitMatch> {
        Box::pin(std::future::pending())
    }

    /// Resolves every target to tabs 1 and 2, refusing it when one is a local shell the caller
    /// may not reach.
    fn broadcast(
        &self,
        target: SendTarget<TabId>,
        bytes: Vec<u8>,
        caller: BroadcastCaller,
    ) -> HostFuture<'_, Vec<TabId>> {
        let resolved = vec![TabId(1), TabId(2)];
        let local: Vec<TabId> = resolved
            .iter()
            .copied()
            .filter(|tab| self.local.contains(tab))
            .collect();
        let sent = caller
            .local_shells
            .admit_tabs("broadcast.send", &local)
            .map(|()| {
                self.broadcast_callers.lock().expect("lock").push(caller);
                self.broadcasts.lock().expect("lock").push((target, bytes));
                resolved
            });
        Box::pin(async move { sent })
    }

    fn invoke_button(&self, _tab: TabId, _bar: ButtonBarId, _index: u32) -> HostFuture<'_, ()> {
        Box::pin(async { Ok(()) })
    }

    fn invoke_button_with(
        &self,
        _tab: TabId,
        _bar: ButtonBarId,
        _index: u32,
        answers: ButtonAnswers,
        vault: VaultAccess,
    ) -> HostFuture<'_, ()> {
        self.button_vaults.lock().expect("lock").push(vault);
        let taken = answers.is_empty() && !answers.use_defaults();
        Box::pin(async move {
            if taken {
                Ok(())
            } else {
                Err(ApiError::new(
                    ErrorKind::Unavailable,
                    "this host cannot answer button prompts",
                ))
            }
        })
    }

    fn vault_entries(&self) -> HostFuture<'_, Vec<CredentialRef>> {
        let ids = self.vault.clone();
        Box::pin(async move { Ok(ids) })
    }

    fn vault_usernames(
        &self,
        ids: Vec<CredentialRef>,
    ) -> HostFuture<'_, HashMap<CredentialRef, String>> {
        self.name_lookups.lock().expect("lock").extend(&ids);
        let names = self.usernames.clone();
        Box::pin(async move { Ok(names) })
    }

    fn vault_tag_credentials(
        &self,
    ) -> HostFuture<'_, transitus_core::profiles::protocol::TagCredentials> {
        self.tag_reads.fetch_add(1, Ordering::Relaxed);
        let tagged = self
            .tagged
            .clone()
            .unwrap_or_else(transitus_core::profiles::protocol::TagCredentials::unknown);
        Box::pin(async move {
            if let Some(meeting) = &self.meeting {
                meeting.arrive().await;
            }
            Ok(tagged)
        })
    }

    fn check_vault_entries(
        &self,
        origin: CallOrigin,
        ids: Vec<CredentialRef>,
    ) -> HostFuture<'_, ()> {
        self.entry_checks.lock().expect("lock").push(ids.clone());
        let checked = if self.vault_locked {
            Err(ApiError::new(ErrorKind::Unavailable, "the vault is locked"))
        } else {
            ids.iter().try_for_each(|id| {
                if !self.vault.contains(id) {
                    return Err(ApiError::not_found("the vault entry does not exist"));
                }
                match (self.entry_scripts.get(id), origin.script()) {
                    (None, _) => Ok(()),
                    (Some(allowed), Some(script)) if allowed.contains(script) => Ok(()),
                    _ => Err(ApiError::denied(
                        "the vault entry allows only the scripts it lists",
                    )),
                }
            })
        };
        Box::pin(async move { checked })
    }

    fn vault_find(&self, labels: Vec<String>) -> HostFuture<'_, Vec<VaultMatch>> {
        self.label_lookups
            .lock()
            .expect("lock")
            .push(labels.clone());
        let matches = labels
            .into_iter()
            .map(|label| match self.labels.get(&label) {
                _ if self.no_vault => VaultMatch::unavailable(label),
                Some(id) => VaultMatch::found(label, *id),
                None => VaultMatch::unmatched(label, VaultMatchReason::Missing),
            })
            .collect();
        Box::pin(async move { Ok(matches) })
    }

    fn set_vault_tags(
        &self,
        origin: CallOrigin,
        id: CredentialRef,
        tags: Vec<String>,
    ) -> HostFuture<'_, ()> {
        self.tag_writes
            .lock()
            .expect("lock")
            .push((origin, id, tags.clone()));
        let result = if self.vault_locked {
            Err(ApiError::new(ErrorKind::Unavailable, "the vault is locked"))
        } else if !self.vault.contains(&id) {
            Err(ApiError::not_found("the vault entry does not exist"))
        } else {
            self.vault_tags.lock().expect("lock").insert(id, tags);
            Ok(())
        };
        Box::pin(async move { result })
    }

    fn resolve_password(
        &self,
        origin: CallOrigin,
        _id: CredentialRef,
    ) -> HostFuture<'_, Secret<String>> {
        self.secret_reads.fetch_add(1, Ordering::SeqCst);
        self.secret_origins.lock().expect("lock").push(origin);
        Box::pin(async { Ok(Secret::new("hunter2".to_owned())) })
    }

    fn script_secret(
        &self,
        _origin: CallOrigin,
        script: ScriptIdentity,
        name: ScriptSecretName,
    ) -> HostFuture<'_, Secret<String>> {
        let read = self.script_vault.get(&script, &name);
        Box::pin(async move { read })
    }

    fn set_script_secret(
        &self,
        _origin: CallOrigin,
        script: ScriptIdentity,
        name: ScriptSecretName,
        value: Secret<String>,
    ) -> HostFuture<'_, bool> {
        let written = self.script_vault.set(&script, &name, value);
        Box::pin(async move { written })
    }

    fn script_secret_unlisted(
        &self,
        _origin: &CallOrigin,
        script: &ScriptIdentity,
        name: &ScriptSecretName,
        access: ScriptSecretAccess,
    ) {
        self.script_vault.unlisted(script, name, access);
    }

    fn ui(&self, origin: CallOrigin, prompt: UiPrompt) -> HostFuture<'_, UiAnswer> {
        self.prompts.lock().expect("lock").push((origin, prompt));
        if let Some(cancel) = &self.cancel_on_ask {
            cancel.cancel();
        }
        let answer = self.ui_answer.clone();
        let dialog = answer.is_none().then(|| Dialog(self.withdrawn.clone()));
        Box::pin(async move {
            let _dialog = dialog;
            match answer {
                Some(answer) => Ok(answer),
                None => std::future::pending().await,
            }
        })
    }

    fn run_command(
        &self,
        origin: CallOrigin,
        spec: RunCommandSpec,
    ) -> HostFuture<'_, CommandOutput> {
        self.commands.lock().expect("lock").push((origin, spec));
        let output = self.command_output.clone();
        Box::pin(async move {
            match output {
                Some(output) => Ok(output),
                None => std::future::pending().await,
            }
        })
    }

    fn export_write(&self, origin: CallOrigin, job: ExportJob) -> HostFuture<'_, ExportWritten> {
        let written = ExportWritten {
            path: job.path.display().to_string(),
            counts: vec![ExportCount {
                kind: "session".into(),
                count: 3,
            }],
        };
        self.exports.lock().expect("lock").push((origin, job));
        Box::pin(async move { Ok(written) })
    }

    fn import_apply(&self, origin: CallOrigin, job: ImportJob) -> HostFuture<'_, ImportReport> {
        let report = ImportReport {
            applied: job.applies(),
            counts: vec![ImportCount {
                kind: "session".into(),
                created: 2,
                ..ImportCount::default()
            }],
            ..ImportReport::default()
        };
        self.imports.lock().expect("lock").push((origin, job));
        Box::pin(async move { Ok(report) })
    }

    fn run_update(&self, run: RunKey, update: RunUpdate) -> HostFuture<'_, ()> {
        self.run_updates.lock().expect("lock").push((run, update));
        Box::pin(async { Ok(()) })
    }

    fn tab_holder(&self, tab: TabId) -> Option<TabHolder> {
        self.holders.lock().expect("lock").get(&tab).cloned()
    }

    fn tab_acquire(&self, run: &RunKey, tab: TabId) -> HostFuture<'_, ()> {
        self.acquired.lock().expect("lock").push((run.clone(), tab));
        Box::pin(async { Ok(()) })
    }
}

/// A dialog [`FakeHost::ui`] never answers; dropping it counts as withdrawn.
struct Dialog(Arc<AtomicUsize>);

impl Drop for Dialog {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

struct Fixture {
    dir: tempfile::TempDir,
    host: Arc<FakeHost>,
    api: Api,
}

fn fixture_with(locked: LockedFields, host: FakeHost) -> Fixture {
    let dir = tempfile::tempdir().expect("tempdir");
    let host = Arc::new(host);
    let api = Api::open(dir.path(), locked, host.clone()).expect("open");
    Fixture { dir, host, api }
}

/// A fixture whose store keeps parsed sessions however new their files are, on a file system it
/// does that on: a container has the usual temporary folder on an overlay.
fn caching_fixture(host: FakeHost) -> Fixture {
    let dir = if cfg!(target_os = "linux") {
        tempfile::tempdir_in("/dev/shm").expect("tempdir")
    } else {
        tempfile::tempdir().expect("tempdir")
    };
    let host = Arc::new(host);
    let api = Api::open(dir.path(), LockedFields::default(), host.clone()).expect("open");
    *api.store.snapshots.lock().expect("lock") = SessionSnapshotCache::with_settle(Duration::ZERO);
    Fixture { dir, host, api }
}

fn fixture() -> Fixture {
    fixture_with(LockedFields::default(), FakeHost::default())
}

impl Fixture {
    async fn call(&self, method: &str, params: Value) -> Result<Value, ApiError> {
        let request = Request::from_json(method, params)?;
        self.api.call(request, &CancelToken::new()).await
    }

    /// How many session files the checks of all writes so far loaded.
    fn session_files_read(&self) -> u64 {
        self.api.store.snapshots.lock().expect("lock").files_read()
    }

    async fn folder(&self, name: &str, parent: Option<Value>) -> Value {
        self.call("folders.create", json!({ "name": name, "parent": parent }))
            .await
            .expect("folder")
    }
}

fn ssh_protocol() -> Value {
    json!({
        "protocol": "Ssh",
        "host": "10.0.0.1",
        "port": 22,
        "auth_method": "Password",
        "algorithm_profile": null,
        "credential": null,
        "proxy": null
    })
}

#[tokio::test]
async fn a_session_created_through_the_api_is_exactly_what_the_gui_store_reads_back() {
    let f = fixture();
    let folder = f.folder("Lab", None).await;

    let created = f
        .call(
            "sessions.create",
            json!({ "name": "core-sw1", "folder": folder["id"], "tags": ["lab"], "protocol": ssh_protocol() }),
        )
        .await
        .expect("create");

    let created: Session = serde_json::from_value(created).expect("session");
    let gui_store = TypedStore::<domain::Session>::open(f.dir.path(), 1).expect("store");
    let stored = gui_store.load(created.id).expect("load").into_value();
    assert_eq!(stored, created.clone().into_domain());
    let read = f
        .call("sessions.get", json!({ "id": created.id }))
        .await
        .expect("get");
    assert_eq!(
        serde_json::from_value::<Session>(read).expect("session"),
        created
    );
}

#[tokio::test]
async fn updates_in_a_row_load_only_the_sessions_that_changed() {
    let f = caching_fixture(FakeHost::default());
    let mut sessions = Vec::new();
    for i in 0..50 {
        let params = json!({ "name": format!("s{i}"), "protocol": ssh_protocol() });
        sessions.push(f.call("sessions.create", params).await.expect("create"));
    }

    for (i, session) in sessions.iter_mut().take(20).enumerate() {
        session["notes"] = json!(format!("rack {i}"));
        let before = f.session_files_read();
        f.call("sessions.update", json!({ "session": session }))
            .await
            .expect("update");
        let loaded = f.session_files_read() - before;
        assert!(loaded <= 2, "update {i} loaded {loaded} files");
    }
}

#[tokio::test]
async fn plain_tables_with_every_protocol_setting_are_stored_and_read_back_unchanged() {
    let f = fixture();
    let folder = f.folder("Lab", None).await;
    let protocols = [
        json!({
            "protocol": "Ssh", "host": "10.0.0.1", "port": 22, "auth_method": "PublicKey",
            "transfer_mode": "SftpWithScpFallback",
            "proxy": { "kind": "Socks", "value": {
                "host": "p", "port": 1080, "credential": null, "username": "ops", "version": "v4a"
            } },
            "options": {
                "forwards": [{ "kind": "dynamic", "bind_port": 1080, "socks_auth_required": true }],
                "agent_forwarding": true,
                "x11": { "mode": "trusted", "screen": 1 },
                "algorithm_override": { "kex": ["curve25519-sha256"], "allow_legacy": true },
                "delegate_credentials": true
            }
        }),
        json!({
            "protocol": "Rdp", "host": "desk", "port": 3389, "security": "TlsOnly",
            "display": { "monitors": { "on_monitors": true, "left_out": ["DISPLAY2"], "span": true } },
            "channels": { "clipboard": "Both", "drive": { "path": "/share", "read_only": true } },
            "gateway": { "host": "gw.example.com", "port": 8443, "credential": "ask" }
        }),
        json!({ "protocol": "Rdp", "host": "desk", "gateway": "none" }),
        json!({
            "protocol": "Vnc", "host": "kvm", "port": 5900,
            "display": { "security": "Ra2", "view_only": true, "scale": "Fit" }
        }),
        json!({
            "protocol": "Sftp", "host": "files", "port": 2222, "auth_method": "Agent",
            "proxy": { "kind": "Session", "value": SessionId::random() }
        }),
        json!({ "protocol": "Scp", "host": "router", "port": 22, "auth_method": "Password" }),
        json!({
            "protocol": "Ftp", "host": "ftp", "port": 990, "security": "ImplicitTls",
            "username": "ops", "passive": false
        }),
    ];

    for protocol in protocols {
        let created = f
            .call(
                "sessions.create",
                json!({ "name": "s", "folder": folder["id"], "protocol": protocol }),
            )
            .await
            .expect("create");
        let read = f
            .call("sessions.get", json!({ "id": created["id"] }))
            .await
            .expect("get");

        assert!(
            holds_everything_sent(&read["protocol"], &protocol),
            "{read} lost part of {protocol}"
        );
    }
}

#[tokio::test]
async fn a_script_created_session_without_inheritable_settings_is_stored_inheriting_them() {
    let f = fixture();
    let folder = f.folder("Lab", None).await;
    let protocols = [
        (
            json!({ "protocol": "Ssh", "host": "h", "port": 22 }),
            "auth_method",
        ),
        (
            json!({ "protocol": "Telnet", "host": "h", "port": 23 }),
            "terminal_type",
        ),
        (json!({ "protocol": "Serial", "port": "COM1" }), "baud_rate"),
    ];
    for (protocol, key) in protocols {
        let created = f
            .call(
                "sessions.create",
                json!({ "name": "s", "folder": folder["id"], "protocol": protocol }),
            )
            .await
            .expect("create");
        let id: SessionId = serde_json::from_value(created["id"].clone()).expect("id");
        let file = f.dir.path().join("sessions").join(format!("{}.toml", id.0));
        let text = std::fs::read_to_string(file).expect("stored file");
        assert!(!text.contains(&format!("{key} =")), "{key} in {text}");
        assert!(text.contains("port = "), "a port sent is kept: {text}");
    }
}

/// Whether `actual` has every object key of `sent` (to any depth) with the same value.
fn holds_everything_sent(actual: &Value, sent: &Value) -> bool {
    match (actual, sent) {
        (Value::Object(actual), Value::Object(sent)) => sent.iter().all(|(key, sent)| {
            actual
                .get(key)
                .is_some_and(|actual| holds_everything_sent(actual, sent))
        }),
        (Value::Array(actual), Value::Array(sent)) => {
            actual.len() == sent.len()
                && actual
                    .iter()
                    .zip(sent)
                    .all(|(actual, sent)| holds_everything_sent(actual, sent))
        }
        _ => actual == sent,
    }
}

#[tokio::test]
async fn an_update_keeps_the_terminal_settings_and_order_the_gui_stored() {
    let f = fixture();
    let folder = f.folder("Lab", None).await;
    let created = f
        .call(
            "sessions.create",
            json!({ "name": "sw", "folder": folder["id"], "protocol": ssh_protocol() }),
        )
        .await
        .expect("create");
    let id: SessionId = serde_json::from_value(created["id"].clone()).expect("id");
    let gui_store = TypedStore::<domain::Session>::open(f.dir.path(), 1).expect("store");
    let mut stored = gui_store.load(id).expect("load").into_value();
    stored.terminal.logging = domain::SessionLogging::On;
    stored.terminal.color_profile =
        Some(domain::ProfileChoice::Use(domain::ColorProfileId::random()));
    stored.order = Some(4);
    gui_store.save(&stored).expect("save");

    let mut renamed = created.clone();
    renamed["name"] = json!("sw-renamed");
    f.call("sessions.update", json!({ "session": renamed }))
        .await
        .expect("update");

    let after = f.api.store().session(id).expect("session");
    assert_eq!(after.name, "sw-renamed");
    let after = gui_store.load(id).expect("load").into_value();
    assert_eq!(after.terminal, stored.terminal);
    assert_eq!(after.order, Some(4));
}

#[tokio::test]
async fn an_update_keeps_the_description_and_notes_and_the_description_stays_one_line() {
    let f = fixture();
    let folder = f.folder("Lab", None).await;
    let created = f
        .call(
            "sessions.create",
            json!({
                "name": "sw",
                "folder": folder["id"],
                "protocol": ssh_protocol(),
                "description": "Core switch\nrack 4",
                "notes": "Rack 4\nvia the lab jump",
            }),
        )
        .await
        .expect("create");
    assert_eq!(created["description"], "Core switch rack 4");
    assert_eq!(created["notes"], "Rack 4\nvia the lab jump");

    let mut renamed = created.clone();
    renamed["name"] = json!("sw-renamed");
    let updated = f
        .call("sessions.update", json!({ "session": renamed }))
        .await
        .expect("update");

    assert_eq!(updated["description"], "Core switch rack 4");
    let id: SessionId = serde_json::from_value(created["id"].clone()).expect("id");
    let stored = f.api.store().session(id).expect("session");
    assert_eq!(stored.description, "Core switch rack 4");
    assert_eq!(stored.notes, "Rack 4\nvia the lab jump");

    let mut edited = updated.clone();
    edited["description"] = json!("a\r\nb");
    edited["notes"] = json!("");
    let edited = f
        .call("sessions.update", json!({ "session": edited }))
        .await
        .expect("update");
    assert_eq!(edited["description"], "a b");
    assert_eq!(edited["notes"], "");
}

#[tokio::test]
async fn writes_publish_events_carrying_ids_only() {
    let f = fixture();
    let mut events = f.api.events().subscribe();
    let folder = f.folder("Lab", None).await;

    let created = f
        .call(
            "sessions.create",
            json!({ "name": "sw", "folder": folder["id"], "protocol": ssh_protocol() }),
        )
        .await
        .expect("create");

    let folder_id: FolderId = serde_json::from_value(folder["id"].clone()).expect("id");
    let session_id: SessionId = serde_json::from_value(created["id"].clone()).expect("id");
    assert_eq!(
        events.recv().await.expect("event"),
        Event::FolderCreated { folder: folder_id }
    );
    assert_eq!(
        events.recv().await.expect("event"),
        Event::SessionCreated {
            session: session_id
        }
    );
}

#[tokio::test]
async fn a_session_needs_an_existing_folder_and_a_name() {
    let f = fixture();
    let folder = f.folder("Lab", None).await;

    let orphan = f
        .call(
            "sessions.create",
            json!({ "name": "sw", "folder": FolderId::random(), "protocol": ssh_protocol() }),
        )
        .await
        .expect_err("no folder");
    let blank = f
        .call(
            "sessions.create",
            json!({ "name": "  ", "folder": folder["id"], "protocol": ssh_protocol() }),
        )
        .await
        .expect_err("blank");

    assert_eq!(orphan.kind, ErrorKind::NotFound);
    assert_eq!(blank.kind, ErrorKind::InvalidRequest);
}

#[tokio::test]
async fn ftp_settings_with_an_injected_user_name_are_refused_on_create_and_update() {
    let f = fixture();
    let ftp = |username: &str| json!({ "protocol": "Ftp", "host": "ftp", "username": username });
    let refused = f
        .call(
            "sessions.create",
            json!({ "name": "f", "protocol": ftp("ops\r\nDELE /etc") }),
        )
        .await
        .expect_err("a line break in the user name");
    assert_eq!(refused.kind, ErrorKind::InvalidRequest);
    assert!(f.api.store().sessions(None).expect("sessions").is_empty());

    let created = f
        .call(
            "sessions.create",
            json!({ "name": "f", "protocol": ftp("ops") }),
        )
        .await
        .expect("a clean user name");
    let mut injected = created.clone();
    injected["protocol"]["username"] = json!("ops\nQUIT");
    let refused = f
        .call("sessions.update", json!({ "session": injected }))
        .await
        .expect_err("a line break in the user name");
    assert_eq!(refused.kind, ErrorKind::InvalidRequest);
    let mut no_host = created.clone();
    no_host["protocol"]["host"] = json!(" ");
    let refused = f
        .call("sessions.update", json!({ "session": no_host }))
        .await
        .expect_err("an empty host");
    assert_eq!(refused.kind, ErrorKind::InvalidRequest);

    let id: SessionId = serde_json::from_value(created["id"].clone()).expect("id");
    let stored = f.api.store().session(id).expect("session");
    assert_eq!(stored.protocol, created_protocol(&created));
}

#[tokio::test]
async fn tags_over_the_editor_limits_are_refused_on_create_and_update_and_stored_ones_are_kept() {
    let f = fixture();
    let too_many: Vec<String> = (0..33).map(|n| format!("t{n}")).collect();
    for (what, tags) in [
        ("a comma", json!(["a,b"])),
        ("a control character", json!(["a\nb"])),
        ("an empty tag", json!(["  "])),
        ("a long tag", json!(["x".repeat(257)])),
        ("too many", json!(too_many)),
    ] {
        let refused = f
            .call(
                "sessions.create",
                json!({ "name": "t", "tags": tags, "protocol": ssh_protocol() }),
            )
            .await
            .expect_err(what);
        assert_eq!(refused.kind, ErrorKind::InvalidRequest, "{what}");
    }
    assert!(f.api.store().sessions(None).expect("sessions").is_empty());

    let created = f
        .call(
            "sessions.create",
            json!({ "name": "t", "tags": [" lab ", "LAB", "lab", "core"], "protocol": ssh_protocol() }),
        )
        .await
        .expect("clean tags");
    assert_eq!(created["tags"], json!(["core", "LAB", "lab"]));

    let mut edited = created.clone();
    edited["tags"] = json!(["bad,tag"]);
    let refused = f
        .call("sessions.update", json!({ "session": edited }))
        .await
        .expect_err("a comma");
    assert_eq!(refused.kind, ErrorKind::InvalidRequest);

    let id: SessionId = serde_json::from_value(created["id"].clone()).expect("id");
    let gui_store = TypedStore::<domain::Session>::open(f.dir.path(), 1).expect("store");
    let mut legacy = gui_store.load(id).expect("load").into_value();
    legacy.tags = vec!["a,b".to_owned()];
    gui_store.save(&legacy).expect("save");
    let mut same = created.clone();
    same["tags"] = json!(["a,b"]);
    same["name"] = json!("renamed");
    f.call("sessions.update", json!({ "session": same }))
        .await
        .expect("stored tags are not judged again");
}

#[tokio::test]
async fn an_accent_is_stored_and_returned_and_an_unknown_name_is_refused() {
    let f = fixture();
    let created = f
        .call(
            "sessions.create",
            json!({ "name": "a", "accent": "teal", "protocol": ssh_protocol() }),
        )
        .await
        .expect("a known color");
    assert_eq!(created["accent"], json!("teal"));
    let id: SessionId = serde_json::from_value(created["id"].clone()).expect("id");
    assert_eq!(
        f.api.store().session(id).expect("session").accent,
        Some(domain::SessionAccent::Teal)
    );

    let plain = f
        .call(
            "sessions.create",
            json!({ "name": "b", "protocol": ssh_protocol() }),
        )
        .await
        .expect("no color");
    assert!(plain.get("accent").is_none(), "left out while unset");

    let unknown = f
        .call(
            "sessions.create",
            json!({ "name": "c", "accent": "magenta", "protocol": ssh_protocol() }),
        )
        .await
        .expect_err("an unknown color");
    assert_eq!(unknown.kind, ErrorKind::InvalidRequest);

    let mut changed = created.clone();
    changed["accent"] = json!("magenta");
    let refused = f
        .call("sessions.update", json!({ "session": changed }))
        .await
        .expect_err("an unknown color on update");
    assert_eq!(refused.kind, ErrorKind::InvalidRequest);

    let mut cleared = created.clone();
    cleared.as_object_mut().expect("object").remove("accent");
    f.call("sessions.update", json!({ "session": cleared }))
        .await
        .expect("cleared");
    assert_eq!(f.api.store().session(id).expect("session").accent, None);
}

fn knock_protocol(steps: Value) -> Value {
    let mut protocol = ssh_protocol();
    protocol["options"] = json!({ "knock": steps });
    protocol
}

#[tokio::test]
async fn an_invalid_knock_sequence_is_refused_on_create_and_update_without_naming_a_port() {
    let f = fixture();
    let step =
        |port: u32, delay_ms: u32| json!({ "port": port, "protocol": "tcp", "delay_ms": delay_ms });
    let too_many: Vec<Value> = (0..17).map(|n| step(41_000 + n, 0)).collect();
    let cases = [
        ("too many steps", json!(too_many), "at most 16 steps"),
        (
            "a zero port",
            json!([step(41_001, 0), step(0, 0)]),
            "knock step 2",
        ),
        (
            "a step delay over the limit",
            json!([step(41_002, 10_001)]),
            "knock step 1",
        ),
        (
            "a total delay over the limit",
            json!([
                step(41_003, 10_000),
                step(41_004, 10_000),
                step(41_005, 10_000),
                step(41_006, 10_000),
                step(41_007, 10_000),
                step(41_008, 10_000),
                step(41_009, 1)
            ]),
            "add up to at most 60000 ms",
        ),
    ];
    let valid = knock_protocol(json!([step(41_100, 500), step(41_101, 0)]));
    let created = f
        .call(
            "sessions.create",
            json!({ "name": "k", "protocol": valid.clone() }),
        )
        .await
        .expect("a valid sequence");
    let before = f.api.store().sessions(None).expect("sessions");

    for (what, steps, expected) in cases {
        let refused = f
            .call(
                "sessions.create",
                json!({ "name": "bad", "protocol": knock_protocol(steps.clone()) }),
            )
            .await
            .expect_err(what);
        assert_eq!(refused.kind, ErrorKind::InvalidRequest, "{what}");
        assert!(refused.message.starts_with("port knock: "), "{what}");
        assert!(refused.message.contains(expected), "{what}: {refused}");
        assert!(!refused.message.contains("41"), "{what}: {refused}");

        let mut bad = created.clone();
        bad["protocol"] = knock_protocol(steps);
        let refused = f
            .call("sessions.update", json!({ "session": bad }))
            .await
            .expect_err(what);
        assert_eq!(refused.kind, ErrorKind::InvalidRequest, "{what}");
        assert!(refused.message.contains(expected), "{what}: {refused}");
        assert!(!refused.message.contains("41"), "{what}: {refused}");
    }
    assert_eq!(f.api.store().sessions(None).expect("sessions"), before);
}

#[tokio::test]
async fn a_valid_and_an_empty_knock_sequence_are_accepted_on_create_and_update() {
    let f = fixture();
    let valid = knock_protocol(json!([
        { "port": 41_100, "protocol": "udp", "delay_ms": 10_000 }
    ]));
    let created = f
        .call("sessions.create", json!({ "name": "k", "protocol": valid }))
        .await
        .expect("a valid sequence");
    let mut empty = created.clone();
    empty["protocol"] = knock_protocol(json!([]));
    f.call("sessions.update", json!({ "session": empty }))
        .await
        .expect("an empty sequence means no knock");
    let id: SessionId = serde_json::from_value(created["id"].clone()).expect("id");
    let stored = f.api.store().session(id).expect("session");
    let knock = stored
        .protocol
        .ssh()
        .and_then(|ssh| ssh.options.knock.as_ref())
        .expect("an explicit empty sequence is kept");
    assert!(knock.is_empty());
}

fn created_protocol(created: &Value) -> domain::ProtocolConfig {
    serde_json::from_value(created["protocol"].clone()).expect("protocol")
}

#[tokio::test]
async fn a_session_without_a_folder_is_created_and_moved_at_the_top_level() {
    let f = fixture();
    let folder = f.folder("Lab", None).await;
    let gui_store = TypedStore::<domain::Session>::open(f.dir.path(), 1).expect("store");

    let created = f
        .call(
            "sessions.create",
            json!({ "name": "sw", "protocol": ssh_protocol() }),
        )
        .await
        .expect("create at the top level");
    assert_eq!(created["folder"], Value::Null);
    let id: SessionId = serde_json::from_value(created["id"].clone()).expect("id");
    assert_eq!(gui_store.load(id).expect("load").into_value().folder, None);

    let moved = f
        .call("sessions.move", json!({ "id": id, "folder": folder["id"] }))
        .await
        .expect("move into the folder");
    assert_eq!(moved["folder"], folder["id"]);
    let not_empty = f
        .call("folders.delete", json!({ "id": folder["id"] }))
        .await
        .expect_err("the folder holds the session");
    assert_eq!(not_empty.kind, ErrorKind::InvalidRequest);

    let back = f
        .call("sessions.move", json!({ "id": id }))
        .await
        .expect("move to the top level");
    assert_eq!(back["folder"], Value::Null);
    assert_eq!(gui_store.load(id).expect("load").into_value().folder, None);
    f.call("folders.delete", json!({ "id": folder["id"] }))
        .await
        .expect("the folder is empty again");
}

#[tokio::test]
async fn an_update_cannot_change_a_field_the_admin_policy_locks() {
    let locked = LockedFields {
        proxy: true,
        ..LockedFields::default()
    };
    let f = fixture_with(locked, FakeHost::default());
    let folder = f.folder("Lab", None).await;
    let created = f
        .call(
            "sessions.create",
            json!({ "name": "sw", "folder": folder["id"], "protocol": ssh_protocol() }),
        )
        .await
        .expect("create");
    let mut jumped = created.clone();
    jumped["protocol"]["proxy"] = json!({ "kind": "Session", "value": SessionId::random() });

    let err = f
        .call("sessions.update", json!({ "session": jumped }))
        .await
        .expect_err("locked");

    assert_eq!(err.kind, ErrorKind::PermissionDenied);
    let session_id: SessionId = serde_json::from_value(created["id"].clone()).expect("id");
    let stored = f.api.store().session(session_id).expect("stored");
    assert_eq!(stored.protocol.proxy(), None);
}

#[tokio::test]
async fn forbidding_ssh_forwarding_rejects_creating_and_updating_sessions_that_use_it() {
    let locked = LockedFields {
        ssh_agent_forwarding: true,
        ssh_port_forwarding: true,
        ..LockedFields::default()
    };
    let f = fixture_with(locked, FakeHost::default());
    let folder = f.folder("Lab", None).await;
    let with_options = |options: Value| {
        let mut protocol = ssh_protocol();
        protocol["options"] = options;
        protocol
    };

    let refused = f
        .call(
            "sessions.create",
            json!({
                "name": "sw",
                "folder": folder["id"],
                "protocol": with_options(json!({ "agent_forwarding": true })),
            }),
        )
        .await
        .expect_err("locked");
    assert_eq!(refused.kind, ErrorKind::PermissionDenied);
    assert_eq!(
        refused.message,
        "SSH agent forwarding is locked by the administrator policy"
    );

    let created = f
        .call(
            "sessions.create",
            json!({ "name": "sw", "folder": folder["id"], "protocol": ssh_protocol() }),
        )
        .await
        .expect("a session without forwarding is accepted");
    let mut forwarded = created.clone();
    forwarded["protocol"] = with_options(json!({ "forwards": [{
        "kind": "local",
        "bind_port": 8080,
        "remote_host": "db",
        "remote_port": 5432
    }] }));
    let err = f
        .call("sessions.update", json!({ "session": forwarded }))
        .await
        .expect_err("locked");
    assert_eq!(err.kind, ErrorKind::PermissionDenied);
    assert_eq!(
        err.message,
        "SSH port forwarding is locked by the administrator policy"
    );
}

#[tokio::test]
async fn an_rdp_session_is_saved_with_a_valid_gateway_only() {
    let f = fixture();
    let rdp = |gateway: Value| json!({ "protocol": "Rdp", "host": "desk", "gateway": gateway });

    let created = f
        .call(
            "sessions.create",
            json!({ "name": "ok", "protocol": rdp(json!({ "host": "gw.example.com" })) }),
        )
        .await
        .expect("a valid gateway");
    assert_eq!(
        created["protocol"]["gateway"],
        json!({ "host": "gw.example.com", "credential": "same_as_session" })
    );

    for gateway in [
        json!({ "host": "https://gw" }),
        json!({ "host": "gw", "port": 0 }),
        json!({ "host": "gw", "credential": "sometimes" }),
    ] {
        let refused = f
            .call(
                "sessions.create",
                json!({ "name": "bad", "protocol": rdp(gateway) }),
            )
            .await
            .expect_err("refused");
        assert_eq!(refused.kind, ErrorKind::InvalidRequest);
    }
}

#[tokio::test]
async fn forbidding_rdp_without_nla_rejects_saving_a_tls_only_session() {
    let locked = LockedFields {
        rdp_allow_tls_only: true,
        ..LockedFields::default()
    };
    let f = fixture_with(locked, FakeHost::default());
    let folder = f.folder("Lab", None).await;
    let rdp = |security: &str| {
        json!({
            "protocol": "Rdp",
            "host": "desk.example",
            "port": 3389,
            "display": {},
            "credential": null,
            "proxy": null,
            "security": security,
            "connect_attempts": 5
        })
    };

    let refused = f
        .call(
            "sessions.create",
            json!({ "name": "desk", "folder": folder["id"], "protocol": rdp("TlsOnly") }),
        )
        .await
        .expect_err("locked");
    assert_eq!(refused.kind, ErrorKind::PermissionDenied);
    assert_eq!(
        refused.message,
        "RDP without NLA is locked by the administrator policy"
    );

    let created = f
        .call(
            "sessions.create",
            json!({ "name": "desk", "folder": folder["id"], "protocol": rdp("Nla") }),
        )
        .await
        .expect("NLA is always allowed");
    let mut downgraded = created.clone();
    downgraded["protocol"]["security"] = json!("TlsOnly");
    let err = f
        .call("sessions.update", json!({ "session": downgraded }))
        .await
        .expect_err("locked");
    assert_eq!(err.kind, ErrorKind::PermissionDenied);
}

#[tokio::test]
async fn a_folder_cannot_move_under_its_own_descendant_and_only_empty_folders_delete() {
    let f = fixture();
    let top = f.folder("Top", None).await;
    let child = f.folder("Child", Some(top["id"].clone())).await;

    let cycle = f
        .call(
            "folders.move",
            json!({ "id": top["id"], "parent": child["id"] }),
        )
        .await
        .expect_err("cycle");
    let not_empty = f
        .call("folders.delete", json!({ "id": top["id"] }))
        .await
        .expect_err("not empty");

    assert_eq!(cycle.kind, ErrorKind::InvalidRequest);
    assert_eq!(not_empty.kind, ErrorKind::InvalidRequest);
    f.call("folders.delete", json!({ "id": child["id"] }))
        .await
        .expect("delete child");
    f.call("folders.delete", json!({ "id": top["id"] }))
        .await
        .expect("delete top");
    assert_eq!(
        f.call("folders.list", Value::Null).await.expect("list"),
        json!([])
    );
}

#[tokio::test(start_paused = true)]
async fn a_wait_for_that_never_matches_fails_with_a_timeout() {
    let f = fixture();

    let err = f
        .call(
            "tabs.wait_for",
            json!({ "tab": 1, "pattern": "login:", "timeout_ms": 30_000 }),
        )
        .await
        .expect_err("times out");

    assert_eq!(err.kind, ErrorKind::Timeout);
}

#[tokio::test]
async fn a_cancelled_token_aborts_a_pending_wait_for() {
    let f = fixture();
    let cancel = CancelToken::new();
    let request = Request::from_json(
        "tabs.wait_for",
        json!({ "tab": 1, "pattern": "login:", "timeout_ms": 60_000 }),
    )
    .expect("request");
    let canceller = cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(20)).await;
        canceller.cancel();
    });

    let err = f.api.call(request, &cancel).await.expect_err("cancelled");

    assert_eq!(err.kind, ErrorKind::Cancelled);
}

#[tokio::test]
async fn keys_are_sent_as_their_terminal_bytes_and_unknown_names_are_refused() {
    let f = fixture();

    f.call(
        "tabs.send_keys",
        json!({ "tab": 4, "keys": ["ctrl-c", "enter"] }),
    )
    .await
    .expect("send");
    let err = f
        .call("tabs.send_keys", json!({ "tab": 4, "keys": ["hyper-x"] }))
        .await
        .expect_err("unknown");

    assert_eq!(
        *f.host.sent.lock().expect("lock"),
        vec![(TabId(4), vec![0x03, b'\r'])]
    );
    assert_eq!(err.kind, ErrorKind::InvalidRequest);
}

#[tokio::test]
async fn text_and_keys_report_what_the_host_could_not_type() {
    let typed_all = fixture();
    let partly = fixture_with(
        LockedFields::default(),
        FakeHost {
            skipped: 2,
            ..FakeHost::default()
        },
    );
    let text = json!({ "tab": 4, "text": "ls" });
    let keys = json!({ "tab": 4, "keys": ["enter"] });

    for (method, params) in [("tabs.send_text", text), ("tabs.send_keys", keys)] {
        let all = typed_all.call(method, params.clone()).await.expect("sent");
        let some = partly.call(method, params).await.expect("sent");

        assert_eq!(all, json!({ "skipped": 0 }), "{method}");
        assert_eq!(some, json!({ "skipped": 2 }), "{method}");
    }
}

#[tokio::test]
async fn a_broadcast_hands_6_1s_target_and_encoded_line_to_the_host() {
    let f = fixture();

    let result = f
        .call(
            "broadcast.send",
            json!({ "target": { "kind": "all_tabs_in_window" }, "text": "uptime", "line_ending": "crlf" }),
        )
        .await
        .expect("broadcast");

    assert_eq!(result, json!({ "tabs": [1, 2] }));
    assert_eq!(
        *f.host.broadcasts.lock().expect("lock"),
        vec![(SendTarget::AllTabsInWindow, b"uptime\r\n".to_vec())]
    );
}

const BAR: &str = "5d8f3b8e-6d2c-4a41-9d73-2f0a9a0f7c11";

#[tokio::test]
async fn a_button_invoke_without_answers_runs_and_one_with_answers_needs_a_host_that_takes_them() {
    let f = fixture();
    let invoke = |extra: serde_json::Value| {
        let mut params = json!({ "tab": 1, "bar": BAR, "button": 0 });
        params
            .as_object_mut()
            .expect("object")
            .extend(extra.as_object().expect("object").clone());
        f.call("button_bars.invoke", params)
    };

    assert_eq!(invoke(json!({})).await, Ok(json!(null)));
    assert_eq!(invoke(json!({ "answers": {} })).await, Ok(json!(null)));
    for extra in [
        json!({ "answers": { "Name": "Rick" } }),
        json!({ "use_defaults": true }),
    ] {
        let err = invoke(extra)
            .await
            .expect_err("the fake host takes no answers");
        assert_eq!(err.kind, ErrorKind::Unavailable);
    }
}

#[tokio::test]
async fn a_button_invoke_hands_the_host_the_callers_vault_access_and_an_anonymous_caller_none() {
    let f = fixture();
    let listed = CredentialRef::random();
    let invoke = || {
        Request::from_json(
            "button_bars.invoke",
            json!({ "tab": 1, "bar": BAR, "button": 0 }),
        )
        .expect("request")
    };
    let granted = CallOrigin::new("job.lua", true).with_vault(VaultAccess::only([listed]));

    f.api
        .call_as(invoke(), &granted, &CancelToken::new())
        .await
        .expect("granted caller");
    f.api
        .call(invoke(), &CancelToken::new())
        .await
        .expect("anonymous caller");

    assert_eq!(
        *f.host.button_vaults.lock().expect("lock"),
        [VaultAccess::only([listed]), VaultAccess::none()]
    );
}

#[tokio::test]
async fn a_button_invoke_carries_the_script_identity_of_the_caller_to_the_host() {
    let f = fixture();
    let identity = ScriptIdentity::parse("network/sync.lua").expect("identity");
    let invoke = || {
        Request::from_json(
            "button_bars.invoke",
            json!({ "tab": 1, "bar": BAR, "button": 0 }),
        )
        .expect("request")
    };
    let script = CallOrigin::new("sync.lua", false).with_script(Some(identity.clone()));

    f.api
        .call_as(invoke(), &script, &CancelToken::new())
        .await
        .expect("script caller");
    f.api
        .call_as(
            invoke(),
            &CallOrigin::new("job.lua", false),
            &CancelToken::new(),
        )
        .await
        .expect("caller without identity");

    let seen = f.host.button_vaults.lock().expect("lock");
    assert_eq!(seen[0].script(), Some(&identity));
    assert_eq!(seen[1].script(), None);
}

#[tokio::test]
async fn button_answers_over_the_limits_are_refused_before_the_host_sees_them() {
    let f = fixture();
    let many: serde_json::Map<String, serde_json::Value> =
        (0..17).map(|n| (format!("L{n}"), json!("v"))).collect();

    for answers in [
        serde_json::Value::Object(many),
        json!({ "Name": "x".repeat(257) }),
        json!({ "N".repeat(257): "x" }),
        json!({ "Name": "a\u{1b}[31m" }),
        json!({ "Na\nme": "x" }),
    ] {
        let err = f
            .call(
                "button_bars.invoke",
                json!({ "tab": 1, "bar": BAR, "button": 0, "answers": answers }),
            )
            .await
            .expect_err("refused");
        assert_eq!(err.kind, ErrorKind::InvalidRequest);
    }
}

async fn broadcast_bytes(params: serde_json::Value) -> Vec<u8> {
    let f = fixture();
    f.call("broadcast.send", params).await.expect("broadcast");
    let sent = f.host.broadcasts.lock().expect("lock");
    assert_eq!(sent.len(), 1);
    sent[0].1.clone()
}

#[tokio::test]
async fn a_broadcast_reads_key_tokens_only_when_keys_is_set() {
    let target = json!({ "kind": "all_tabs_in_window" });

    let keyed =
        broadcast_bytes(json!({ "target": target, "text": "ls{key:enter}", "keys": true })).await;
    let plain = broadcast_bytes(json!({ "target": target, "text": "ls{key:enter}" })).await;
    let explicit_off =
        broadcast_bytes(json!({ "target": target, "text": "ls{key:enter}", "keys": false })).await;

    assert_eq!(keyed, b"ls\r");
    assert_eq!(plain, b"ls{key:enter}");
    assert_eq!(explicit_off, b"ls{key:enter}");
}

#[tokio::test]
async fn a_doubled_brace_is_a_literal_brace_when_keys_is_set() {
    let bytes = broadcast_bytes(json!({
        "target": { "kind": "all_tabs_in_window" }, "text": "{{x}}", "keys": true
    }))
    .await;

    assert_eq!(bytes, b"{x}");
}

#[tokio::test]
async fn a_broadcast_with_keys_rejects_text_it_cannot_read() {
    for (text, fragment) in [("{key:nope}", "nope"), ("a{oops}", "position 2")] {
        let f = fixture();

        let err = f
            .call(
                "broadcast.send",
                json!({ "target": { "kind": "all_tabs_in_window" }, "text": text, "keys": true }),
            )
            .await
            .expect_err("unreadable text");

        assert_eq!(err.kind, ErrorKind::InvalidRequest, "{text}");
        assert!(err.message.contains(fragment), "{text}: {}", err.message);
        assert!(f.host.broadcasts.lock().expect("lock").is_empty(), "{text}");
    }
}

#[tokio::test]
async fn a_broadcast_cannot_combine_keys_with_a_line_ending() {
    let f = fixture();

    let err = f
        .call(
            "broadcast.send",
            json!({
                "target": { "kind": "all_tabs_in_window" }, "text": "ls",
                "keys": true, "line_ending": "lf"
            }),
        )
        .await
        .expect_err("combined");

    assert_eq!(err.kind, ErrorKind::InvalidRequest);
    assert!(f.host.broadcasts.lock().expect("lock").is_empty());
}

#[tokio::test]
async fn the_vault_lists_ids_and_a_secret_needs_a_grant() {
    struct Deny;
    impl SecretGrant for Deny {
        fn allows(&self, _: CredentialRef) -> bool {
            false
        }
    }
    struct Allow;
    impl SecretGrant for Allow {
        fn allows(&self, _: CredentialRef) -> bool {
            true
        }
    }
    let id = CredentialRef::random();
    let f = fixture_with(
        LockedFields::default(),
        FakeHost {
            vault: vec![id],
            ..FakeHost::default()
        },
    );

    let listed = f.call("vault.list", Value::Null).await.expect("list");
    let origin = CallOrigin::new("script", false);
    let denied = f
        .api
        .resolve_secret(id, &Deny, &origin, &CancelToken::new())
        .await
        .expect_err("denied");

    assert_eq!(listed, json!([{ "id": id.0.to_string() }]));
    assert_eq!(denied.kind, ErrorKind::PermissionDenied);
    assert_eq!(f.host.secret_reads.load(Ordering::SeqCst), 0);
    let secret = f
        .api
        .resolve_secret(id, &Allow, &origin, &CancelToken::new())
        .await
        .expect("granted");
    assert_eq!(secret.expose_secret(), "hunter2");
    let origins = f.host.secret_origins.lock().expect("lock");
    assert_eq!(origins.len(), 1);
    assert!(!origins[0].attended());
    assert_eq!(origins[0].label(), "script");
}

#[tokio::test]
async fn a_resolved_vault_secret_is_masked_in_the_tab_reads_of_its_run() {
    struct Allow;
    impl SecretGrant for Allow {
        fn allows(&self, _: CredentialRef) -> bool {
            true
        }
    }
    let id = CredentialRef::random();
    let f = fixture_with(
        LockedFields::default(),
        FakeHost {
            vault: vec![id],
            open: vec![TabId(1)],
            screen_line: "Password: hunter2".into(),
            ..FakeHost::default()
        },
    );
    let origin = CallOrigin::new("script", false).with_run(RunKey::generate());
    let other = CallOrigin::new("script", false).with_run(RunKey::generate());
    async fn read(f: &Fixture, origin: &CallOrigin) -> Result<Value, ApiError> {
        let request = Request::from_json("tabs.read_screen", json!({ "tab": 1 })).expect("request");
        f.api.call_as(request, origin, &CancelToken::new()).await
    }

    let before = read(&f, &origin).await.expect("read");
    f.api
        .resolve_secret(id, &Allow, &origin, &CancelToken::new())
        .await
        .expect("granted");
    let after = read(&f, &origin).await.expect("read");
    let other_run = read(&f, &other).await.expect("read");

    assert_eq!(before["lines"], json!(["Password: hunter2"]));
    assert_eq!(after["lines"], json!(["Password: <secret>"]));
    assert_eq!(other_run["lines"], json!(["Password: hunter2"]));
}

#[tokio::test]
async fn an_already_cancelled_token_runs_nothing() {
    let f = fixture();
    let cancel = CancelToken::new();
    cancel.cancel();
    let request =
        Request::from_json("tabs.send_text", json!({ "tab": 1, "text": "x" })).expect("request");

    let err = f.api.call(request, &cancel).await.expect_err("cancelled");

    assert_eq!(err.kind, ErrorKind::Cancelled);
    assert!(f.host.sent.lock().expect("lock").is_empty());
}

#[test]
fn the_api_and_its_call_future_can_be_shared_across_threads() {
    fn assert_send_sync<T: Send + Sync>() {}
    fn assert_send<T: Send>(_: &T) {}
    assert_send_sync::<Api>();
    let f = fixture();
    let cancel = CancelToken::new();

    let call = f.api.call(Request::ListTabs(Default::default()), &cancel);

    assert_send(&call);
}

struct Only(Vec<CredentialRef>);

impl SecretGrant for Only {
    fn allows(&self, id: CredentialRef) -> bool {
        self.0.contains(&id)
    }
}

fn vault_with_names() -> (CredentialRef, CredentialRef, FakeHost) {
    let (listed, unlisted) = (CredentialRef::random(), CredentialRef::random());
    let host = FakeHost {
        vault: vec![listed, unlisted],
        usernames: HashMap::from([(listed, "svc".to_owned()), (unlisted, "root".to_owned())]),
        ..FakeHost::default()
    };
    (listed, unlisted, host)
}

#[tokio::test]
async fn a_grant_adds_user_names_only_for_the_ids_it_allows() {
    let (listed, unlisted, host) = vault_with_names();
    let f = fixture_with(LockedFields::default(), host);

    let list = f
        .api
        .list_vault(&Only(vec![listed]), &CancelToken::new())
        .await
        .expect("list");

    assert_eq!(
        list,
        json!([
            { "id": listed.0.to_string(), "username": "svc" },
            { "id": unlisted.0.to_string() }
        ])
    );
    assert_eq!(*f.host.name_lookups.lock().expect("lock"), [listed]);
}

#[tokio::test]
async fn a_grant_that_allows_nothing_never_asks_the_host_for_names() {
    let (listed, unlisted, host) = vault_with_names();
    let f = fixture_with(LockedFields::default(), host);

    let list = f
        .api
        .list_vault(&Only(Vec::new()), &CancelToken::new())
        .await
        .expect("list");

    assert_eq!(
        list,
        json!([{ "id": listed.0.to_string() }, { "id": unlisted.0.to_string() }])
    );
    assert!(f.host.name_lookups.lock().expect("lock").is_empty());
}

#[tokio::test]
async fn a_host_without_names_such_as_a_locked_vault_gives_ids_without_an_error() {
    let id = CredentialRef::random();
    let f = fixture_with(
        LockedFields::default(),
        FakeHost {
            vault: vec![id],
            ..FakeHost::default()
        },
    );

    let list = f
        .api
        .list_vault(&Only(vec![id]), &CancelToken::new())
        .await
        .expect("list");

    assert_eq!(list, json!([{ "id": id.0.to_string() }]));
}

#[tokio::test]
async fn a_plain_vault_list_request_never_returns_a_user_name() {
    let (listed, unlisted, host) = vault_with_names();
    let f = fixture_with(LockedFields::default(), host);

    let list = f.call("vault.list", Value::Null).await.expect("list");

    assert_eq!(
        list,
        json!([{ "id": listed.0.to_string() }, { "id": unlisted.0.to_string() }])
    );
    assert!(f.host.name_lookups.lock().expect("lock").is_empty());
}
