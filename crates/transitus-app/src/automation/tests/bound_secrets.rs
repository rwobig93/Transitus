//! Script secrets bound to secret parameters in the window: read as the script's own identity
//! before the run starts, handed over as handles, replaced for one run from the form, refused
//! by the allowed list, the policy or a skipped unlock; and widening a secret's allowed list.

use std::time::Instant;

use transitus_core::logging::Secret;
use transitus_core::model::{RunScope, ScriptEntry, ScriptSecretName, ScriptSettings};
use transitus_script::api::{FormFieldType, SecretValue, UiAnswer};
use transitus_script::host::{Parameters, RunSecrets};

use super::parameters::{Rig, lua, no_tab};
use super::script_secrets::{host, identity, lock, name, unlock, vault_with};
use super::*;
use crate::automation::parameters::{
    Answered, Asking, Binder, Decision, Declared, Launch as RunLaunch,
};
use crate::session::test_support::LockedLogin;
use crate::session_lock::UnlockHub;
use crate::session_lock::tests::Capture;

const VALUE: &str = "nbt_bound-0462-value";
const PASSWORD: &str = "[[parameter]]\nname = \"password\"\ntype = \"secret\"\nrequired = true\n";
const PRINTS: &str = "print(transitus.args.password)";

/// The choices binding the parameter `password` to the script secret `netbox`.
fn bound_entry() -> ScriptEntry {
    let mut entry = ScriptEntry::default();
    entry.parameter_mut("password").secret = Some(name("netbox"));
    entry
}

/// `login.lua` declaring `password` with `ask`, the binding applied, as the host identifies it.
fn declared(ask: &str) -> Declared {
    let source = lua("", &format!("ask = \"{ask}\"\n{PASSWORD}"), PRINTS);
    Declared::of(Parameters::parse(&source, "--").expect("parameters"))
        .with_settings(&bound_entry(), &RunScope::default())
        .with_identity(Some(identity("login.lua")))
}

fn launch() -> RunLaunch {
    RunLaunch::new("login.lua".to_owned(), Asking::ByScript, None)
}

fn binder(host: Arc<GuiHost>, forbidden: bool) -> (Binder, Arc<RunSecrets>) {
    let secrets = Arc::new(RunSecrets::new());
    (Binder::new(host, secrets.clone(), forbidden), secrets)
}

/// The value the handle of `password` in `answered` stands for, read before the run ends.
fn kept(secrets: &RunSecrets, answered: &Answered) -> String {
    let args = answered
        .result
        .as_ref()
        .expect("resolved")
        .as_ref()
        .expect("submitted");
    secrets
        .resolve(Some(&answered.run), &args["password"])
        .expect("a handle of the run")
        .expose_secret()
        .to_owned()
}

/// Runs the bound read of `declared` for a run with no values given.
async fn bind(declared: &Declared, binder: &Binder) -> Answered {
    let Decision::Run(args) = declared.decide(&BTreeMap::new(), Asking::ByScript) else {
        panic!("a bound secret is a value, so the run starts without a form");
    };
    declared
        .bind(&launch(), args, binder)
        .expect("a binding to read")
        .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_panel_run_reads_the_bound_secret_and_the_script_gets_only_a_handle() {
    let dir = tempfile::tempdir().expect("tempdir");
    let slot = vault_with(dir.path(), &[("netbox", VALUE, "login.lua")]);
    let mut rig = Rig::with_vault(no_tab(), slot, |_| {});
    rig.write("login.lua", &lua("", PASSWORD, PRINTS));
    ScriptSettings::in_config_dir(rig.h.dir.path())
        .update(&identity("login.lua"), |entry| *entry = bound_entry())
        .expect("settings");

    let task = rig.run("login.lua");
    assert!(!rig.automation.has_prompt(), "the binding is the value");
    assert!(!rig.attempted, "not attempted before the secret is read");
    let delivered = rig.deliver(task);
    let attempted = rig.attempted;
    let (succeeded, lines) = rig.finished().await;

    assert!(succeeded, "{lines:?}");
    assert!(
        lines.len() == 1 && lines[0].starts_with("sec_"),
        "{lines:?}"
    );
    assert!(attempted, "the run was attempted once the secret was read");
    assert_eq!(
        rig.notice().as_deref(),
        Some(strings::SCRIPTS_NO_TAB_HINT),
        "the run started, bound to no tab"
    );
    for text in [format!("{delivered:?}"), format!("{lines:?}")] {
        assert!(!text.contains(VALUE), "{text}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn under_ask_always_the_bound_field_is_empty_and_a_typed_value_wins_for_that_run_only() {
    const TYPED: &str = "typed-for-this-run";
    let dir = tempfile::tempdir().expect("tempdir");
    let slot = vault_with(dir.path(), &[("netbox", VALUE, "login.lua")]);
    let (hub, _asked) = UnlockHub::new();
    let (binder, secrets) = binder(host(&slot, &hub), false);
    let declared = declared("always");
    let settings = ScriptSettings::in_config_dir(dir.path());
    settings
        .update(&identity("login.lua"), |entry| *entry = bound_entry())
        .expect("settings");
    let before = std::fs::read_to_string(settings.file()).expect("file");

    let Decision::Ask(fields) = declared.decide(&BTreeMap::new(), Asking::ByScript) else {
        panic!("ask = always opens the form");
    };
    assert_eq!(fields.len(), 1);
    let field = &fields[0];
    assert_eq!(
        (field.field_type, field.required, field.default.clone()),
        (FormFieldType::Secret, Some(false), None),
        "empty and optional, so leaving it uses the binding"
    );
    assert!(
        field
            .description
            .as_deref()
            .is_some_and(|note| note.contains("Bound to netbox")),
        "{field:?}"
    );
    assert!(!format!("{fields:?}").contains(VALUE));

    let answer = |secrets: BTreeMap<String, SecretValue>| {
        let (tx, rx) = tokio::sync::oneshot::channel();
        tx.send(Ok(UiAnswer::Form {
            values: BTreeMap::new(),
            secrets,
        }))
        .expect("answer");
        rx
    };
    let form = |fields| declared.form(&launch(), fields, binder.clone());
    let untouched = form(fields.clone()).answered(answer(BTreeMap::new())).await;
    let typed = [(
        "password".to_owned(),
        SecretValue::new(Secret::new(TYPED.to_owned())),
    )];
    let replaced = form(fields.clone())
        .answered(answer(typed.into_iter().collect()))
        .await;
    let next = form(fields).answered(answer(BTreeMap::new())).await;

    assert_eq!(kept(&secrets, &untouched), VALUE);
    assert_eq!(kept(&secrets, &replaced), TYPED);
    assert_eq!(
        kept(&secrets, &next),
        VALUE,
        "the next run uses the binding again"
    );
    assert_eq!(
        std::fs::read_to_string(settings.file()).expect("file"),
        before,
        "the settings are never written"
    );
    let vault = slot.get().expect("vault");
    let stored = vault
        .lock()
        .expect("vault")
        .get_script_secret_for(&name("netbox"), &identity("login.lua"))
        .expect("stored");
    assert_eq!(
        stored.expose_secret(),
        VALUE,
        "the vault value is unchanged"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_form_for_a_missing_value_leaves_the_bound_field_out() {
    const FOLDER: &str = "[[parameter]]\nname = \"folder\"\ntype = \"string\"\nrequired = true\n";
    let source = lua("", &format!("{FOLDER}{PASSWORD}"), PRINTS);
    let declared = Declared::of(Parameters::parse(&source, "--").expect("parameters"))
        .with_settings(&bound_entry(), &RunScope::default());

    let names = |asking| -> Vec<String> {
        match declared.decide(&BTreeMap::new(), asking) {
            Decision::Ask(fields) => fields.into_iter().map(|field| field.name).collect(),
            other => panic!("{other:?}"),
        }
    };

    assert_eq!(names(Asking::ByScript), ["folder"]);
    assert_eq!(
        names(Asking::Always),
        ["folder", "password"],
        "Run... shows every field"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_locked_vault_asks_for_the_unlock_and_a_skip_fails_the_run_by_name() {
    let mut login = LockedLogin::new(None, "ssh-password");
    login.answer_at(true, Instant::now());
    login
        .vault()
        .lock()
        .expect("vault")
        .save_script_secret(
            &name("netbox"),
            Some(Secret::new(VALUE.to_owned())),
            vec![identity("login.lua")],
        )
        .expect("save");
    login.lock();
    let (events, _) = mpsc::unbounded_channel();
    let gui = Arc::new(GuiHost::new(events, login.slot()).with_unlock(Some(login.hub.clone())));
    let (binder, _) = binder(gui, false);
    let declared = declared("missing");

    let reading = tokio::spawn(async move { bind(&declared, &binder).await });
    login.request().await;
    login.answer_at(false, Instant::now());
    let answered = reading.await.expect("task");

    let reason = answered.result.expect_err("skipped");
    assert!(
        reason.contains("`password`") && reason.contains("`netbox`") && reason.contains("locked"),
        "{reason}"
    );
    assert!(!reason.contains(VALUE), "{reason}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_secret_that_does_not_allow_the_script_is_refused_and_logged_without_the_value() {
    let capture = Capture::global();
    let dir = tempfile::tempdir().expect("tempdir");
    let slot = vault_with(dir.path(), &[("netbox", VALUE, "other.lua")]);
    let (hub, _asked) = UnlockHub::new();
    let (binder, secrets) = binder(host(&slot, &hub), false);

    let answered = bind(&declared("missing"), &binder).await;

    let reason = answered.result.expect_err("not allowed");
    assert!(
        reason.contains("`password`") && reason.contains("allowed scripts"),
        "{reason}"
    );
    assert_eq!(secrets.held(&answered.run), 0);
    let logged = capture.logged();
    assert!(
        logged
            .lines()
            .any(|line| line.contains("script secret refused")
                && line.contains("login.lua")
                && line.contains("not-on-allowed-list")),
        "{logged}"
    );
    assert!(!logged.contains(VALUE), "{logged}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_admin_policy_keeps_a_bound_secret_unread() {
    let dir = tempfile::tempdir().expect("tempdir");
    let slot = vault_with(dir.path(), &[("netbox", VALUE, "login.lua")]);
    lock(&slot);
    let (hub, mut asked) = UnlockHub::new();
    let (binder, _) = binder(host(&slot, &hub), true);

    let answered = bind(&declared("missing"), &binder).await;

    let reason = answered.result.expect_err("forbidden");
    assert!(
        reason.contains("`password`") && reason.contains("administrator"),
        "{reason}"
    );
    assert!(asked.try_recv().is_err(), "nothing asked the vault");
}

// ---- widening the allowed list ------------------------------------------------------------

fn allowed(slot: &VaultSlot) -> Vec<String> {
    let vault = slot.get().expect("vault");
    let vault = vault.lock().expect("vault");
    vault
        .script_secret_allowed(&name("netbox"))
        .expect("allowed")
        .iter()
        .map(ToString::to_string)
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_grant_adds_only_the_given_script_once_and_keeps_the_value() {
    let capture = Capture::global();
    let dir = tempfile::tempdir().expect("tempdir");
    let slot = vault_with(dir.path(), &[("netbox", VALUE, "granted/first.lua")]);
    let (hub, _asked) = UnlockHub::new();
    let gui = host(&slot, &hub);
    let netbox: ScriptSecretName = name("netbox");
    let second = identity("granted/second.lua");

    let added = gui.grant_script_secret(&netbox, &second, false).await;
    let again = gui.grant_script_secret(&netbox, &second, false).await;

    assert_eq!((added, again), (Ok(true), Ok(false)));
    assert_eq!(allowed(&slot), ["granted/first.lua", "granted/second.lua"]);
    let vault = slot.get().expect("vault");
    let value = vault
        .lock()
        .expect("vault")
        .get_script_secret_for(&netbox, &second)
        .expect("readable now");
    assert_eq!(value.expose_secret(), VALUE);
    let logged = capture.logged();
    assert!(
        logged
            .lines()
            .any(|line| line.contains("allowed list widened")
                && line.contains("granted/second.lua")
                && line.contains("netbox")),
        "{logged}"
    );
    assert!(!logged.contains(VALUE), "{logged}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_grant_on_a_locked_vault_asks_and_a_skip_changes_nothing() {
    let dir = tempfile::tempdir().expect("tempdir");
    let slot = vault_with(dir.path(), &[("netbox", VALUE, "first.lua")]);
    lock(&slot);
    let (hub, mut asked) = UnlockHub::new();
    let gui = host(&slot, &hub);

    let granting = tokio::spawn({
        let gui = gui.clone();
        async move {
            gui.grant_script_secret(&name("netbox"), &identity("second.lua"), false)
                .await
        }
    });
    asked.recv().await.expect("the unlock dialog was asked for");
    hub.answer_at(false, Instant::now());

    assert_eq!(granting.await.expect("task"), Err(GrantError::Locked));
    unlock(&slot);
    assert_eq!(allowed(&slot), ["first.lua"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_grant_is_refused_under_the_policy_and_at_the_list_cap() {
    let dir = tempfile::tempdir().expect("tempdir");
    let slot = vault_with(dir.path(), &[("netbox", VALUE, "first.lua")]);
    let (hub, _asked) = UnlockHub::new();
    let gui = host(&slot, &hub);
    let netbox = name("netbox");

    let forbidden = gui
        .grant_script_secret(&netbox, &identity("second.lua"), true)
        .await;
    assert_eq!(allowed(&slot), ["first.lua"], "the policy changes nothing");
    let full: Vec<_> = (0..transitus_vault::MAX_ALLOWED_SCRIPTS)
        .map(|index| identity(&format!("s{index}.lua")))
        .collect();
    slot.get()
        .expect("vault")
        .lock()
        .expect("vault")
        .save_script_secret(&netbox, None, full)
        .expect("fill");
    let capped = gui
        .grant_script_secret(&netbox, &identity("second.lua"), false)
        .await;

    assert_eq!(forbidden, Err(GrantError::Forbidden));
    assert_eq!(capped, Err(GrantError::ListFull));
    assert_eq!(allowed(&slot).len(), transitus_vault::MAX_ALLOWED_SCRIPTS);
    assert!(!allowed(&slot).contains(&"second.lua".to_owned()));
}
