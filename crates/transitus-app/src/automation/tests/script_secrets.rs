//! Script secrets in the window: the host reads them through the vault's allowed list, asks to
//! unlock the vault for an attended run, logs uses and refusals without the value, and the
//! scripts panel runs a library script as its library path under the admin policy.

use std::sync::Mutex as StdMutex;
use std::time::Instant;

use transitus_core::logging::Secret;
use transitus_core::model::{ScriptIdentity, ScriptSecretName};
use transitus_script::api::{CallOrigin, ScriptSecretAccess};
use transitus_vault::{MasterPasswordKek, Vault};

use super::parameters::{Rig, no_tab};
use super::*;
use crate::session_lock::UnlockHub;
use crate::session_lock::tests::Capture;

const MASTER: &str = "script secrets master";

pub(super) fn identity(text: &str) -> ScriptIdentity {
    ScriptIdentity::parse(text).expect("identity")
}

pub(super) fn name(text: &str) -> ScriptSecretName {
    ScriptSecretName::parse(text).expect("name")
}

pub(super) fn kek() -> MasterPasswordKek {
    MasterPasswordKek::for_tests(Secret::new(MASTER.to_owned())).expect("kek")
}

/// An unlocked vault in `dir` holding each `(name, value, allowed script)`.
pub(super) fn vault_with(dir: &Path, secrets: &[(&str, &str, &str)]) -> VaultSlot {
    let mut vault = Vault::create(dir, &kek()).expect("vault");
    for (secret, value, allowed) in secrets {
        vault
            .save_script_secret(
                &name(secret),
                Some(Secret::new((*value).to_owned())),
                vec![identity(allowed)],
            )
            .expect("save");
    }
    VaultSlot::filled(Arc::new(StdMutex::new(vault)))
}

pub(super) fn lock(slot: &VaultSlot) {
    slot.get().expect("vault").lock().expect("lock").lock();
}

pub(super) fn unlock(slot: &VaultSlot) {
    slot.get()
        .expect("vault")
        .lock()
        .expect("lock")
        .unlock(&kek())
        .expect("unlock");
}

/// A host over `slot` that asks `hub` for the unlock.
pub(super) fn host(slot: &VaultSlot, hub: &UnlockHub) -> Arc<GuiHost> {
    let (events, _) = mpsc::unbounded_channel();
    Arc::new(GuiHost::new(events, slot.clone()).with_unlock(Some(hub.clone())))
}

fn run_origin(attended: bool) -> CallOrigin {
    CallOrigin::new("sync.lua", attended).with_run(api::RunKey::generate())
}

/// What the host answers to a read of `secret` by `script` as `origin`, on its own task.
fn read(
    host: &Arc<GuiHost>,
    origin: CallOrigin,
    script: &str,
    secret: &str,
) -> tokio::task::JoinHandle<Result<String, ApiError>> {
    let (host, script, secret) = (host.clone(), identity(script), name(secret));
    tokio::spawn(async move {
        host.script_secret(origin, script, secret)
            .await
            .map(|value| value.expose_secret().clone())
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_attended_read_of_a_locked_vault_asks_for_the_unlock_and_reads_after_it() {
    let dir = tempfile::tempdir().expect("tempdir");
    let slot = vault_with(dir.path(), &[("netbox", "nbt_after-unlock", "sync.lua")]);
    lock(&slot);
    let (hub, mut asked) = UnlockHub::new();

    let reading = read(&host(&slot, &hub), run_origin(true), "sync.lua", "netbox");
    asked.recv().await.expect("the dialog was asked for");
    unlock(&slot);
    hub.answer_at(true, Instant::now());

    assert_eq!(
        reading.await.expect("task"),
        Ok("nbt_after-unlock".to_owned())
    );
}

/// Saving a login needs the entry's allowed scripts, which only the unlocked vault can read.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_attended_run_is_asked_to_unlock() {
    use transitus_script::api::CredentialAccess;
    use transitus_vault::{EntryKind, VaultEntry};

    let dir = tempfile::tempdir().expect("tempdir");
    let slot = vault_with(&dir.path().join("vault"), &[]);
    let entry = VaultEntry::new(EntryKind::Password(Secret::new("pw".to_owned())));
    slot.get()
        .expect("vault")
        .lock()
        .expect("lock")
        .put_entry(&entry)
        .expect("entry");
    lock(&slot);
    let (hub, mut asked) = UnlockHub::new();
    let store = dir.path().join("store");
    let api =
        Arc::new(api::Api::open(&store, LockedFields::default(), host(&slot, &hub)).expect("api"));
    let save = |attended: bool| {
        let origin = run_origin(attended)
            .with_credential_access(CredentialAccess::limited([entry.id], false));
        let request = api::Request::from_json(
            "sessions.create",
            serde_json::json!({ "name": "s", "protocol": {
                "protocol": "Ssh", "host": "h", "credential": entry.id } }),
        )
        .expect("request");
        let api = api.clone();
        tokio::spawn(async move {
            api.call_as(request, &origin, &api::CancelToken::new())
                .await
        })
    };

    let unattended = save(false).await.expect("task").expect_err("locked");
    assert!(asked.try_recv().is_err(), "nobody is there to ask");
    let saving = save(true);
    asked.recv().await.expect("the dialog was asked for");
    unlock(&slot);
    hub.answer_at(true, Instant::now());

    assert_eq!(unattended.kind, ErrorKind::Unavailable);
    let saved = saving.await.expect("task").expect("saved after the unlock");
    assert_eq!(saved["protocol"]["credential"], serde_json::json!(entry.id));
    assert_eq!(api.store().sessions(None).expect("sessions").len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_skipped_unlock_leaves_the_read_unavailable() {
    let dir = tempfile::tempdir().expect("tempdir");
    let slot = vault_with(dir.path(), &[("netbox", "nbt_skipped", "sync.lua")]);
    lock(&slot);
    let (hub, mut asked) = UnlockHub::new();

    let reading = read(&host(&slot, &hub), run_origin(true), "sync.lua", "netbox");
    asked.recv().await.expect("the dialog was asked for");
    hub.answer_at(false, Instant::now());

    let err = reading.await.expect("task").expect_err("skipped");
    assert_eq!(
        (err.kind, err.message.as_str()),
        (ErrorKind::Unavailable, "the vault is locked")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unattended_read_of_a_locked_vault_fails_at_once_without_asking() {
    let dir = tempfile::tempdir().expect("tempdir");
    let slot = vault_with(dir.path(), &[("netbox", "nbt_unattended", "sync.lua")]);
    lock(&slot);
    let (hub, mut asked) = UnlockHub::new();

    let err = read(&host(&slot, &hub), run_origin(false), "sync.lua", "netbox")
        .await
        .expect("task")
        .expect_err("locked");

    assert_eq!(err.kind, ErrorKind::Unavailable);
    assert!(asked.try_recv().is_err(), "no dialog for an unattended run");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_a_vault_a_read_is_unavailable() {
    let (hub, _asked) = UnlockHub::new();

    let err = read(
        &host(&VaultSlot::default(), &hub),
        run_origin(true),
        "sync.lua",
        "netbox",
    )
    .await
    .expect("task")
    .expect_err("no vault");

    assert_eq!(
        (err.kind, err.message.as_str()),
        (ErrorKind::Unavailable, "there is no vault")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_read_of_an_unopened_vault_says_it_could_not_be_opened() {
    let (hub, _asked) = UnlockHub::new();
    let slot = VaultSlot::default();
    slot.mark_unopened();

    let err = read(&host(&slot, &hub), run_origin(true), "sync.lua", "netbox")
        .await
        .expect("task")
        .expect_err("unopened");

    assert_eq!(
        (err.kind, err.message.as_str()),
        (ErrorKind::Unavailable, "the vault could not be opened")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn uses_and_refusals_are_logged_with_the_script_and_the_name_never_the_value() {
    const VALUE: &str = "nbt_logged-never-0451";
    let capture = Capture::global();
    let dir = tempfile::tempdir().expect("tempdir");
    let slot = vault_with(
        dir.path(),
        &[("logged-secret", VALUE, "logged/allowed.lua")],
    );
    let (hub, _asked) = UnlockHub::new();
    let host = host(&slot, &hub);

    let used = read(
        &host,
        run_origin(true),
        "logged/allowed.lua",
        "logged-secret",
    );
    let refused = read(&host, run_origin(true), "logged/other.lua", "logged-secret");
    let written = host
        .set_script_secret(
            run_origin(true),
            identity("logged/other.lua"),
            name("logged-secret"),
            Secret::new("nbt_overwrite-never-0451".to_owned()),
        )
        .await;
    host.script_secret_unlisted(
        &run_origin(true),
        &identity("logged/other.lua"),
        &name("logged-unlisted"),
        ScriptSecretAccess::Read,
    );

    assert_eq!(used.await.expect("task"), Ok(VALUE.to_owned()));
    assert_eq!(
        refused.await.expect("task").expect_err("refused").kind,
        ErrorKind::PermissionDenied
    );
    assert_eq!(
        written.expect_err("not allowed to replace").kind,
        ErrorKind::PermissionDenied
    );
    let logged = capture.logged();
    let lines: Vec<&str> = logged
        .lines()
        .filter(|line| line.contains("logged/"))
        .collect();
    let has = |needles: &[&str]| {
        lines
            .iter()
            .any(|line| needles.iter().all(|needle| line.contains(needle)))
    };
    assert!(
        has(&[
            "INFO",
            "script secret used",
            "logged/allowed.lua",
            "logged-secret",
            "read"
        ]),
        "{logged}"
    );
    assert!(
        has(&[
            "WARN",
            "script secret refused",
            "logged/other.lua",
            "not-on-allowed-list",
            "read"
        ]),
        "{logged}"
    );
    assert!(
        has(&[
            "WARN",
            "script secret refused",
            "not-on-allowed-list",
            "write"
        ]),
        "{logged}"
    );
    assert!(
        has(&[
            "WARN",
            "script secret refused",
            "logged-unlisted",
            "not-in-manifest"
        ]),
        "{logged}"
    );
    assert!(
        !logged.contains(VALUE) && !logged.contains("nbt_overwrite-never-0451"),
        "{logged}"
    );
}

const PANEL_TOKEN: &str = "nbt_panel-token";

/// A library script `sync.lua` reading `netbox`, then `other`.
const SYNC: &str = "-- transitus:capabilities\n-- api = [\"secrets:read\"]\n\
    -- secrets = [\"netbox\", \"other\"]\n\
    local value = transitus.secrets.get{ name = 'netbox' }.value\n\
    print(value == 'nbt_panel-token', value)\n\
    print(pcall(transitus.secrets.get, { name = 'other' }))\n";

/// A rig whose vault holds `netbox` allowing `sync.lua` and `other` allowing another script,
/// opened with the admin policy forbidding script secrets or not.
fn rig_with_secrets(dir: &Path, forbidden: bool) -> Rig {
    let slot = vault_with(
        dir,
        &[
            ("netbox", PANEL_TOKEN, "sync.lua"),
            ("other", "nbt_other-panel-token", "elsewhere.lua"),
        ],
    );
    let rig = Rig::with_vault(no_tab(), slot, |automation| {
        automation.set_script_secrets_forbidden(forbidden);
    });
    rig.write("sync.lua", SYNC);
    rig.allow("sync.lua");
    rig
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_library_script_reads_the_secret_that_allows_its_library_path_and_no_other() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut rig = rig_with_secrets(dir.path(), false);

    let _ = rig.run("sync.lua");
    let (succeeded, lines) = rig.finished().await;

    assert!(succeeded, "{lines:?}");
    assert_eq!(lines[0], "true\t<secret>", "{lines:?}");
    assert!(
        lines[1].starts_with("false")
            && lines[1].contains("script `sync.lua` is not allowed to use script secret `other`"),
        "{lines:?}"
    );
    assert!(!lines.iter().any(|line| line.contains("nbt_")), "{lines:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_admin_policy_at_open_refuses_a_panel_run_and_each_change_applies_to_the_next() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut rig = rig_with_secrets(dir.path(), true);

    let _ = rig.run("sync.lua");
    let (forbidden, refused) = rig.finished().await;
    rig.automation.set_script_secrets_forbidden(false);
    let _ = rig.run("sync.lua");
    let (allowed, read) = rig.finished().await;
    rig.automation.set_script_secrets_forbidden(true);
    let _ = rig.run("sync.lua");
    let (forbidden_again, _) = rig.finished().await;

    assert!(!forbidden, "{refused:?}");
    assert!(
        refused
            .iter()
            .any(|line| line
                .contains("your administrator does not allow scripts to use script secrets")),
        "{refused:?}"
    );
    assert!(allowed, "{read:?}");
    assert_eq!(read[0], "true\t<secret>", "{read:?}");
    assert!(
        !forbidden_again,
        "a policy set while the API serves applies"
    );
}
